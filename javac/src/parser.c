#include "javac.h"

typedef struct {
    const char *file;
    Token *toks;
    int ntoks;
    int pos;
    CompilationUnit *cu;
    const char *cur_class_name;
    int anon_counter;
} Parser;

static Type *parse_type(Parser *p);
static void parse_class_member(Parser *p, CompilationUnit *cu, int cd_idx);
static void parse_param_list(Parser *p, Param **out_params, int *out_np);
static int parse_type_decl(Parser *p, CompilationUnit *cu, const char *outer_name, bool outer_is_iface,
                           bool is_pub, bool is_stat, bool is_abs, bool is_fin);

static Token *peek(Parser *p) { return &p->toks[p->pos]; }
static Token *peek_at(Parser *p, int off) {
    int idx = p->pos + off;
    if (idx >= p->ntoks) idx = p->ntoks - 1;
    return &p->toks[idx];
}
static Token *advance(Parser *p) {
    Token *t = &p->toks[p->pos];
    if (t->kind != TOK_EOF) p->pos++;
    return t;
}
static bool check(Parser *p, TokenKind k) { return peek(p)->kind == k; }
static bool match(Parser *p, TokenKind k) {
    if (check(p, k)) { advance(p); return true; }
    return false;
}
static Token *expect(Parser *p, TokenKind k, const char *msg) {
    if (check(p, k)) return advance(p);
    compile_error(p->file, peek(p)->line, "expected %s, got '%s'", msg, peek(p)->text);
    return peek(p);
}

/* --- Type Helpers --- */
Type *make_prim_type(TypeKind k) {
    Type *t = xcalloc(1, sizeof(Type));
    t->kind = k;
    return t;
}
Type *make_class_type(const char *internal_name) {
    Type *t = xcalloc(1, sizeof(Type));
    t->kind = TY_CLASS;
    t->name = xstrdup(internal_name);
    return t;
}
Type *make_array_type(Type *elem, int dims) {
    Type *t = xcalloc(1, sizeof(Type));
    t->kind = TY_ARRAY;
    t->elem = elem;
    t->dims = dims;
    return t;
}
bool type_is_numeric(Type *t) {
    return t && (t->kind == TY_BYTE || t->kind == TY_SHORT || t->kind == TY_CHAR ||
                 t->kind == TY_INT || t->kind == TY_LONG || t->kind == TY_FLOAT || t->kind == TY_DOUBLE);
}
bool type_is_integral(Type *t) {
    return t && (t->kind == TY_BYTE || t->kind == TY_SHORT || t->kind == TY_CHAR ||
                 t->kind == TY_INT || t->kind == TY_LONG);
}
bool type_is_wide(Type *t) {
    return t && (t->kind == TY_LONG || t->kind == TY_DOUBLE);
}
bool type_equals(Type *a, Type *b) {
    if (!a || !b) return false;
    if (a->kind != b->kind) return false;
    if (a->kind == TY_CLASS) return strcmp(a->name, b->name) == 0;
    if (a->kind == TY_ARRAY) return a->dims == b->dims && type_equals(a->elem, b->elem);
    return true;
}

void type_to_descriptor(Type *t, char *buf, size_t sz) {
    if (!t) { snprintf(buf, sz, "V"); return; }
    switch (t->kind) {
        case TY_VOID: snprintf(buf, sz, "V"); break;
        case TY_BOOLEAN: snprintf(buf, sz, "Z"); break;
        case TY_BYTE: snprintf(buf, sz, "B"); break;
        case TY_SHORT: snprintf(buf, sz, "S"); break;
        case TY_CHAR: snprintf(buf, sz, "C"); break;
        case TY_INT: snprintf(buf, sz, "I"); break;
        case TY_LONG: snprintf(buf, sz, "J"); break;
        case TY_FLOAT: snprintf(buf, sz, "F"); break;
        case TY_DOUBLE: snprintf(buf, sz, "D"); break;
        case TY_CLASS: snprintf(buf, sz, "L%s;", t->name); break;
        case TY_ARRAY: {
            char inner[512];
            type_to_descriptor(t->elem, inner, sizeof(inner));
            size_t pos = 0;
            for (int i = 0; i < t->dims && pos + 1 < sz; i++) buf[pos++] = '[';
            snprintf(buf + pos, sz - pos, "%s", inner);
            break;
        }
        default: snprintf(buf, sz, "Ljava/lang/Object;"); break;
    }
}

static bool is_prim_token(TokenKind k) {
    return k == TOK_KW_BOOLEAN || k == TOK_KW_BYTE || k == TOK_KW_SHORT ||
           k == TOK_KW_CHAR || k == TOK_KW_INT || k == TOK_KW_LONG ||
           k == TOK_KW_FLOAT || k == TOK_KW_DOUBLE || k == TOK_KW_VOID;
}

static Type *parse_base_type(Parser *p) {
    Token *t = advance(p);
    switch (t->kind) {
        case TOK_KW_VOID: return make_prim_type(TY_VOID);
        case TOK_KW_BOOLEAN: return make_prim_type(TY_BOOLEAN);
        case TOK_KW_BYTE: return make_prim_type(TY_BYTE);
        case TOK_KW_SHORT: return make_prim_type(TY_SHORT);
        case TOK_KW_CHAR: return make_prim_type(TY_CHAR);
        case TOK_KW_INT: return make_prim_type(TY_INT);
        case TOK_KW_LONG: return make_prim_type(TY_LONG);
        case TOK_KW_FLOAT: return make_prim_type(TY_FLOAT);
        case TOK_KW_DOUBLE: return make_prim_type(TY_DOUBLE);
        case TOK_KW_VAR: return make_prim_type(TY_VAR);
        case TOK_IDENT: {
            char buf[512];
            snprintf(buf, sizeof(buf), "%s", t->text);
            while (match(p, TOK_DOT)) {
                Token *id = expect(p, TOK_IDENT, "identifier");
                strncat(buf, "/", sizeof(buf) - strlen(buf) - 1);
                strncat(buf, id->text, sizeof(buf) - strlen(buf) - 1);
            }
            Type *ct = make_class_type(buf);
            if (check(p, TOK_LT)) {
                int save = p->pos;
                advance(p);
                if (match(p, TOK_GT)) {
                    return ct; /* diamond <> */
                }
                int cap = 4, nta = 0;
                Type **tas = xmalloc((size_t)cap * sizeof(Type *));
                bool ok = true;
                while (!check(p, TOK_EOF)) {
                    Type *ta = NULL;
                    if (match(p, TOK_QUEST)) {
                        if (match(p, TOK_KW_EXTENDS)) {
                            ta = parse_type(p);
                        } else if (match(p, TOK_KW_SUPER)) {
                            parse_type(p);
                            ta = make_class_type("java/lang/Object");
                        } else {
                            ta = make_class_type("java/lang/Object");
                        }
                    } else if (is_prim_token(peek(p)->kind) || check(p, TOK_IDENT)) {
                        ta = parse_type(p);
                    } else {
                        ok = false;
                        break;
                    }
                    if (nta >= cap) { cap *= 2; tas = xrealloc(tas, (size_t)cap * sizeof(Type *)); }
                    tas[nta++] = ta;
                    if (match(p, TOK_COMMA)) continue;
                    if (match(p, TOK_GT)) break;
                    if (peek(p)->kind == TOK_RSHIFT) {
                        peek(p)->kind = TOK_GT;
                        peek(p)->text = ">";
                        break;
                    }
                    if (peek(p)->kind == TOK_URSHIFT) {
                        peek(p)->kind = TOK_RSHIFT;
                        peek(p)->text = ">>";
                        break;
                    }
                    ok = false;
                    break;
                }
                if (!ok) {
                    p->pos = save;
                    free(tas);
                } else {
                    ct->type_args = tas;
                    ct->ntype_args = nta;
                }
            }
            return ct;
        }
        default:
            compile_error(p->file, t->line, "expected type, got '%s'", t->text);
            return make_prim_type(TY_INT);
    }
}

static Type *parse_type(Parser *p) {
    Type *base = parse_base_type(p);
    int dims = 0;
    while (check(p, TOK_LBRACK) && peek_at(p, 1)->kind == TOK_RBRACK) {
        advance(p); advance(p);
        dims++;
    }
    if (dims > 0) return make_array_type(base, dims);
    return base;
}

static Expr *new_expr(ExprKind k, int line) {
    Expr *e = xcalloc(1, sizeof(Expr));
    e->kind = k;
    e->line = line;
    return e;
}

static Stmt *new_stmt(StmtKind k, int line) {
    Stmt *s = xcalloc(1, sizeof(Stmt));
    s->kind = k;
    s->line = line;
    return s;
}

static Expr *parse_expr(Parser *p);
static bool looks_like_lambda_parens(Parser *p);
static Expr *parse_lambda(Parser *p);
static Stmt *parse_stmt(Parser *p);
static Stmt *parse_block(Parser *p);

static Expr *parse_array_init(Parser *p) {
    int line = peek(p)->line;
    expect(p, TOK_LBRACE, "'{'");
    Expr *e = new_expr(EXPR_ARRAY_INIT, line);
    int cap = 8, n = 0;
    Expr **elems = xmalloc((size_t)cap * sizeof(Expr *));
    if (!check(p, TOK_RBRACE)) {
        do {
            if (check(p, TOK_RBRACE)) break;
            if (n >= cap) { cap *= 2; elems = xrealloc(elems, (size_t)cap * sizeof(Expr *)); }
            elems[n++] = check(p, TOK_LBRACE) ? parse_array_init(p) : parse_expr(p);
        } while (match(p, TOK_COMMA));
    }
    expect(p, TOK_RBRACE, "'}'");
    e->u.arr_init.elems = elems;
    e->u.arr_init.nelems = n;
    return e;
}

static void parse_arg_list(Parser *p, Expr ***out_args, int *out_n) {
    expect(p, TOK_LPAREN, "'('");
    int cap = 4, n = 0;
    Expr **args = xmalloc((size_t)cap * sizeof(Expr *));
    if (!check(p, TOK_RPAREN)) {
        do {
            if (n >= cap) { cap *= 2; args = xrealloc(args, (size_t)cap * sizeof(Expr *)); }
            args[n++] = parse_expr(p);
        } while (match(p, TOK_COMMA));
    }
    expect(p, TOK_RPAREN, "')'");
    *out_args = args;
    *out_n = n;
}

static void parse_switch_cases(Parser *p, SwitchCase **out_cases, int *out_ncases) {
    expect(p, TOK_LBRACE, "'{'");
    int cap = 8, ncases = 0;
    SwitchCase *cases = xmalloc((size_t)cap * sizeof(SwitchCase));
    while (!check(p, TOK_RBRACE) && !check(p, TOK_EOF)) {
        bool is_def = false;
        int lcap = 4, nl = 0;
        Expr **labels = xmalloc((size_t)lcap * sizeof(Expr *));
        if (match(p, TOK_KW_CASE)) {
            do {
                if (nl >= lcap) { lcap *= 2; labels = xrealloc(labels, (size_t)lcap * sizeof(Expr *)); }
                labels[nl++] = parse_expr(p);
            } while (match(p, TOK_COMMA));
        } else if (match(p, TOK_KW_DEFAULT)) {
            is_def = true;
        } else {
            compile_error(p->file, peek(p)->line, "expected 'case' or 'default'");
            advance(p);
            continue;
        }

        bool is_arrow = false;
        if (match(p, TOK_ARROW)) {
            is_arrow = true;
        } else {
            expect(p, TOK_COLON, "':' or '->'");
        }

        if (ncases >= cap) { cap *= 2; cases = xrealloc(cases, (size_t)cap * sizeof(SwitchCase)); }
        SwitchCase *sc = &cases[ncases++];
        memset(sc, 0, sizeof(SwitchCase));
        sc->is_default = is_def;
        sc->is_arrow = is_arrow;
        sc->labels = labels;
        sc->nlabels = nl;

        if (is_arrow) {
            if (check(p, TOK_LBRACE)) {
                sc->stmts = xmalloc(sizeof(Stmt *));
                sc->stmts[0] = parse_block(p);
                sc->nstmts = 1;
            } else if (check(p, TOK_KW_THROW)) {
                sc->stmts = xmalloc(sizeof(Stmt *));
                sc->stmts[0] = parse_stmt(p);
                sc->nstmts = 1;
            } else {
                sc->arrow_expr = parse_expr(p);
                match(p, TOK_SEMI);
            }
        } else {
            int scap = 8, ns = 0;
            sc->stmts = xmalloc((size_t)scap * sizeof(Stmt *));
            while (!check(p, TOK_KW_CASE) && !check(p, TOK_KW_DEFAULT) &&
                   !check(p, TOK_RBRACE) && !check(p, TOK_EOF)) {
                if (ns >= scap) { scap *= 2; sc->stmts = xrealloc(sc->stmts, (size_t)scap * sizeof(Stmt *)); }
                sc->stmts[ns++] = parse_stmt(p);
            }
            sc->nstmts = ns;
        }
    }
    expect(p, TOK_RBRACE, "'}'");
    *out_cases = cases;
    *out_ncases = ncases;
}

static bool looks_like_cast(Parser *p) {
    if (!check(p, TOK_LPAREN)) return false;
    Token *t1 = peek_at(p, 1);
    if (is_prim_token(t1->kind) && t1->kind != TOK_KW_VOID) {
        return true;
    }
    if (t1->kind == TOK_IDENT) {
        int i = 2;
        while (peek_at(p, i)->kind == TOK_DOT && peek_at(p, i + 1)->kind == TOK_IDENT) i += 2;
        if (peek_at(p, i)->kind == TOK_LT) {
            int depth = 1; i++;
            while (depth > 0 && peek_at(p, i)->kind != TOK_EOF) {
                TokenKind tk = peek_at(p, i)->kind;
                if (tk == TOK_LT) depth++;
                else if (tk == TOK_GT) depth--;
                else if (tk == TOK_RSHIFT) depth -= 2;
                else if (tk == TOK_URSHIFT) depth -= 3;
                else if (tk == TOK_SEMI || tk == TOK_LBRACE) return false;
                i++;
            }
        }
        while (peek_at(p, i)->kind == TOK_LBRACK && peek_at(p, i + 1)->kind == TOK_RBRACK) i += 2;
        if (peek_at(p, i)->kind == TOK_RPAREN) {
            TokenKind after = peek_at(p, i + 1)->kind;
            if (after == TOK_IDENT || after == TOK_INT_LIT || after == TOK_LONG_LIT ||
                after == TOK_FLOAT_LIT || after == TOK_DOUBLE_LIT || after == TOK_CHAR_LIT ||
                after == TOK_STRING_LIT || after == TOK_KW_TRUE || after == TOK_KW_FALSE ||
                after == TOK_KW_NULL || after == TOK_KW_THIS || after == TOK_KW_SUPER ||
                after == TOK_KW_NEW || after == TOK_LPAREN || after == TOK_BANG ||
                after == TOK_TILDE || after == TOK_PLUS || after == TOK_MINUS) {
                return true;
            }
        }
    }
    return false;
}

static int parse_anon_class(Parser *p, const char *base_name, Expr **args, int nargs, Expr *outer_expr) {
    char aname[512];
    p->anon_counter++;
    if (p->cur_class_name && p->cur_class_name[0]) {
        snprintf(aname, sizeof(aname), "%s$%d", p->cur_class_name, p->anon_counter);
    } else {
        snprintf(aname, sizeof(aname), "$Anon$%d", p->anon_counter);
    }
    int idx = p->cu->nclasses;
    p->cu->classes = xrealloc(p->cu->classes, (size_t)(p->cu->nclasses + 1) * sizeof(ClassDecl));
    ClassDecl *cd = &p->cu->classes[p->cu->nclasses++];
    memset(cd, 0, sizeof(ClassDecl));
    cd->name = xstrdup(aname);
    cd->is_anonymous = true;
    cd->is_synthetic = true;
    cd->outer_name = p->cur_class_name ? xstrdup(p->cur_class_name) : NULL;
    cd->base_type_name = xstrdup(base_name);
    cd->anon_args = args;
    cd->nanon_args = nargs;
    cd->line = peek(p)->line;
    (void)outer_expr;

    const char *saved_cls = p->cur_class_name;
    p->cur_class_name = cd->name;
    expect(p, TOK_LBRACE, "'{'");
    while (!check(p, TOK_RBRACE) && !check(p, TOK_EOF)) {
        parse_class_member(p, p->cu, idx);
    }
    expect(p, TOK_RBRACE, "'}'");
    p->cur_class_name = saved_cls;
    return idx;
}

static bool looks_like_array_mref(Parser *p) {
    int i = 0;
    TokenKind k0 = peek_at(p, i)->kind;
    if (is_prim_token(k0) && k0 != TOK_KW_VOID) {
        i++;
    } else if (k0 == TOK_IDENT) {
        i++;
        while (peek_at(p, i)->kind == TOK_DOT && peek_at(p, i + 1)->kind == TOK_IDENT) i += 2;
        if (peek_at(p, i)->kind == TOK_LT) {
            int depth = 1; i++;
            while (depth > 0 && peek_at(p, i)->kind != TOK_EOF) {
                TokenKind tk = peek_at(p, i)->kind;
                if (tk == TOK_LT) depth++;
                else if (tk == TOK_GT) depth--;
                else if (tk == TOK_RSHIFT) depth -= 2;
                else if (tk == TOK_SEMI) return false;
                i++;
            }
        }
    } else {
        return false;
    }
    int dims = 0;
    while (peek_at(p, i)->kind == TOK_LBRACK && peek_at(p, i + 1)->kind == TOK_RBRACK) {
        i += 2;
        dims++;
    }
    return dims > 0 && peek_at(p, i)->kind == TOK_COLONCOLON && peek_at(p, i + 1)->kind == TOK_KW_NEW;
}

static Expr *parse_primary(Parser *p) {
    Token *t = peek(p);
    int line = t->line;
    if (looks_like_array_mref(p)) {
        Type *aty = parse_type(p);
        expect(p, TOK_COLONCOLON, "'::'");
        expect(p, TOK_KW_NEW, "'new'");
        Expr *mr = new_expr(EXPR_METHOD_REF, line);
        mr->u.mref.arr_ty = aty;
        mr->u.mref.method_name = xstrdup("new");
        return mr;
    }
    if (match(p, TOK_INT_LIT)) { Expr *e = new_expr(EXPR_INT, line); e->u.ival = t->ival; return e; }
    if (match(p, TOK_LONG_LIT)) { Expr *e = new_expr(EXPR_LONG, line); e->u.ival = t->ival; return e; }
    if (match(p, TOK_FLOAT_LIT)) { Expr *e = new_expr(EXPR_FLOAT, line); e->u.dval = t->dval; return e; }
    if (match(p, TOK_DOUBLE_LIT)) { Expr *e = new_expr(EXPR_DOUBLE, line); e->u.dval = t->dval; return e; }
    if (match(p, TOK_CHAR_LIT)) { Expr *e = new_expr(EXPR_CHAR, line); e->u.ival = t->ival; return e; }
    if (match(p, TOK_STRING_LIT)) { Expr *e = new_expr(EXPR_STRING, line); e->u.sval = xstrdup(t->text); return e; }
    if (match(p, TOK_KW_TRUE)) { Expr *e = new_expr(EXPR_BOOL, line); e->u.ival = 1; return e; }
    if (match(p, TOK_KW_FALSE)) { Expr *e = new_expr(EXPR_BOOL, line); e->u.ival = 0; return e; }
    if (match(p, TOK_KW_NULL)) { return new_expr(EXPR_NULL, line); }
    if (match(p, TOK_KW_THIS)) { return new_expr(EXPR_THIS, line); }
    if (match(p, TOK_KW_SUPER)) { return new_expr(EXPR_SUPER, line); }
    if (match(p, TOK_IDENT)) { Expr *e = new_expr(EXPR_IDENT, line); e->u.sval = xstrdup(t->text); return e; }
    if (match(p, TOK_KW_SWITCH)) {
        expect(p, TOK_LPAREN, "'('");
        Expr *cond = parse_expr(p);
        expect(p, TOK_RPAREN, "')'");
        SwitchCase *cases = NULL; int ncases = 0;
        parse_switch_cases(p, &cases, &ncases);
        Expr *e = new_expr(EXPR_SWITCH, line);
        e->u.sw_expr.expr = cond;
        e->u.sw_expr.cases = cases;
        e->u.sw_expr.ncases = ncases;
        return e;
    }
    if (match(p, TOK_LPAREN)) {
        Expr *e = parse_expr(p);
        expect(p, TOK_RPAREN, "')'");
        return e;
    }
    if (match(p, TOK_KW_NEW)) {
        Type *base = parse_base_type(p);
        if (check(p, TOK_LBRACK)) {
            int cap = 4, ndims = 0;
            Expr **dims = xmalloc((size_t)cap * sizeof(Expr *));
            int extra_empty = 0;
            while (match(p, TOK_LBRACK)) {
                if (match(p, TOK_RBRACK)) {
                    extra_empty++;
                } else {
                    if (ndims >= cap) { cap *= 2; dims = xrealloc(dims, (size_t)cap * sizeof(Expr *)); }
                    dims[ndims++] = parse_expr(p);
                    expect(p, TOK_RBRACK, "']'");
                }
            }
            Expr *init = check(p, TOK_LBRACE) ? parse_array_init(p) : NULL;
            Expr *e = new_expr(EXPR_NEW_ARRAY, line);
            e->u.new_arr.elem_ty = base;
            e->u.new_arr.dims = dims;
            e->u.new_arr.ndims = ndims + extra_empty;
            e->u.new_arr.init = init;
            return e;
        } else {
            Expr **args = NULL; int nargs = 0;
            parse_arg_list(p, &args, &nargs);
            int anon_idx = -1;
            if (check(p, TOK_LBRACE)) {
                anon_idx = parse_anon_class(p, base->name, args, nargs, NULL);
            }
            Expr *e = new_expr(EXPR_NEW, line);
            e->u.new_obj.new_ty = base;
            e->u.new_obj.args = args;
            e->u.new_obj.nargs = nargs;
            e->u.new_obj.is_anon = (anon_idx >= 0);
            e->u.new_obj.anon_class_idx = anon_idx;
            e->u.new_obj.outer_expr = NULL;
            return e;
        }
    }
    compile_error(p->file, line, "unexpected token '%s' in expression", t->text);
    advance(p);
    return new_expr(EXPR_INT, line);
}

static Expr *parse_postfix(Parser *p) {
    Expr *e = parse_primary(p);
    while (true) {
        int line = peek(p)->line;
        if (match(p, TOK_DOT)) {
            if (match(p, TOK_KW_THIS)) {
                Expr *m = new_expr(EXPR_MEMBER, line);
                m->u.mem.obj = e;
                m->u.mem.field = xstrdup("this");
                e = m;
            } else if (match(p, TOK_KW_NEW)) {
                Type *base = parse_base_type(p);
                Expr **args = NULL; int nargs = 0;
                parse_arg_list(p, &args, &nargs);
                int anon_idx = -1;
                if (check(p, TOK_LBRACE)) {
                    anon_idx = parse_anon_class(p, base->name, args, nargs, e);
                }
                Expr *nw = new_expr(EXPR_NEW, line);
                nw->u.new_obj.new_ty = base;
                nw->u.new_obj.args = args;
                nw->u.new_obj.nargs = nargs;
                nw->u.new_obj.is_anon = (anon_idx >= 0);
                nw->u.new_obj.anon_class_idx = anon_idx;
                nw->u.new_obj.outer_expr = e;
                e = nw;
            } else {
                Token *id = expect(p, TOK_IDENT, "member name");
                Expr *m = new_expr(EXPR_MEMBER, line);
                m->u.mem.obj = e;
                m->u.mem.field = xstrdup(id->text);
                e = m;
            }
        } else if (match(p, TOK_COLONCOLON)) {
            if (check(p, TOK_LT)) {
                int depth = 1; advance(p);
                while (depth > 0 && !check(p, TOK_EOF)) {
                    if (check(p, TOK_LT)) depth++;
                    else if (check(p, TOK_GT)) depth--;
                    else if (check(p, TOK_RSHIFT)) depth -= 2;
                    advance(p);
                }
            }
            char *mname = NULL;
            if (match(p, TOK_KW_NEW)) mname = xstrdup("new");
            else mname = xstrdup(expect(p, TOK_IDENT, "method name")->text);
            Expr *mr = new_expr(EXPR_METHOD_REF, line);
            mr->u.mref.lhs = e;
            mr->u.mref.method_name = mname;
            mr->u.mref.arr_ty = NULL;
            e = mr;
        } else if (check(p, TOK_LPAREN)) {
            Expr **args = NULL; int nargs = 0;
            parse_arg_list(p, &args, &nargs);
            Expr *c = new_expr(EXPR_CALL, line);
            c->u.call.callee = e;
            c->u.call.args = args;
            c->u.call.nargs = nargs;
            e = c;
        } else if (match(p, TOK_LBRACK)) {
            Expr *idx = parse_expr(p);
            expect(p, TOK_RBRACK, "']'");
            Expr *ax = new_expr(EXPR_INDEX, line);
            ax->u.idx.arr = e;
            ax->u.idx.idx = idx;
            e = ax;
        } else if (match(p, TOK_PLUSPLUS)) {
            Expr *u = new_expr(EXPR_POSTFIX, line);
            u->u.un.op = TOK_PLUSPLUS; u->u.un.sub = e; e = u;
        } else if (match(p, TOK_MINUSMINUS)) {
            Expr *u = new_expr(EXPR_POSTFIX, line);
            u->u.un.op = TOK_MINUSMINUS; u->u.un.sub = e; e = u;
        } else {
            break;
        }
    }
    return e;
}

static Expr *parse_unary(Parser *p) {
    int line = peek(p)->line;
    if (looks_like_cast(p)) {
        advance(p);
        Type *ty = parse_type(p);
        expect(p, TOK_RPAREN, "')'");
        Expr *sub = ((check(p, TOK_IDENT) && peek_at(p, 1)->kind == TOK_ARROW) || looks_like_lambda_parens(p))
                    ? parse_lambda(p) : parse_unary(p);
        Expr *c = new_expr(EXPR_CAST, line);
        c->u.cast.cast_ty = ty;
        c->u.cast.sub = sub;
        return c;
    }
    if (match(p, TOK_PLUSPLUS) || match(p, TOK_MINUSMINUS) ||
        match(p, TOK_PLUS) || match(p, TOK_MINUS) ||
        match(p, TOK_BANG) || match(p, TOK_TILDE)) {
        TokenKind op = p->toks[p->pos - 1].kind;
        Expr *u = new_expr(EXPR_UNARY, line);
        u->u.un.op = op;
        u->u.un.sub = parse_unary(p);
        return u;
    }
    return parse_postfix(p);
}

static Expr *parse_mul(Parser *p) {
    Expr *e = parse_unary(p);
    while (check(p, TOK_STAR) || check(p, TOK_SLASH) || check(p, TOK_PERCENT)) {
        TokenKind op = advance(p)->kind;
        Expr *b = new_expr(EXPR_BINARY, e->line);
        b->u.bin.op = op; b->u.bin.lhs = e; b->u.bin.rhs = parse_unary(p);
        e = b;
    }
    return e;
}

static Expr *parse_add(Parser *p) {
    Expr *e = parse_mul(p);
    while (check(p, TOK_PLUS) || check(p, TOK_MINUS)) {
        TokenKind op = advance(p)->kind;
        Expr *b = new_expr(EXPR_BINARY, e->line);
        b->u.bin.op = op; b->u.bin.lhs = e; b->u.bin.rhs = parse_mul(p);
        e = b;
    }
    return e;
}

static Expr *parse_shift(Parser *p) {
    Expr *e = parse_add(p);
    while (check(p, TOK_LSHIFT) || check(p, TOK_RSHIFT) || check(p, TOK_URSHIFT)) {
        TokenKind op = advance(p)->kind;
        Expr *b = new_expr(EXPR_BINARY, e->line);
        b->u.bin.op = op; b->u.bin.lhs = e; b->u.bin.rhs = parse_add(p);
        e = b;
    }
    return e;
}

static Expr *parse_rel(Parser *p) {
    Expr *e = parse_shift(p);
    while (true) {
        if (check(p, TOK_LT) || check(p, TOK_LE) || check(p, TOK_GT) || check(p, TOK_GE)) {
            TokenKind op = advance(p)->kind;
            Expr *b = new_expr(EXPR_BINARY, e->line);
            b->u.bin.op = op; b->u.bin.lhs = e; b->u.bin.rhs = parse_shift(p);
            e = b;
        } else if (match(p, TOK_KW_INSTANCEOF)) {
            Type *ty = parse_type(p);
            char *bind_var = NULL;
            if (check(p, TOK_IDENT)) {
                bind_var = xstrdup(advance(p)->text);
            }
            Expr *inst = new_expr(EXPR_INSTANCEOF, e->line);
            inst->u.inst.sub = e;
            inst->u.inst.check_ty = ty;
            inst->u.inst.bind_var = bind_var;
            e = inst;
        } else {
            break;
        }
    }
    return e;
}

static Expr *parse_eq(Parser *p) {
    Expr *e = parse_rel(p);
    while (check(p, TOK_EQEQ) || check(p, TOK_NEQ)) {
        TokenKind op = advance(p)->kind;
        Expr *b = new_expr(EXPR_BINARY, e->line);
        b->u.bin.op = op; b->u.bin.lhs = e; b->u.bin.rhs = parse_rel(p);
        e = b;
    }
    return e;
}

static Expr *parse_bitand(Parser *p) {
    Expr *e = parse_eq(p);
    while (match(p, TOK_AMP)) {
        Expr *b = new_expr(EXPR_BINARY, e->line);
        b->u.bin.op = TOK_AMP; b->u.bin.lhs = e; b->u.bin.rhs = parse_eq(p);
        e = b;
    }
    return e;
}

static Expr *parse_bitxor(Parser *p) {
    Expr *e = parse_bitand(p);
    while (match(p, TOK_CARET)) {
        Expr *b = new_expr(EXPR_BINARY, e->line);
        b->u.bin.op = TOK_CARET; b->u.bin.lhs = e; b->u.bin.rhs = parse_bitand(p);
        e = b;
    }
    return e;
}

static Expr *parse_bitor(Parser *p) {
    Expr *e = parse_bitxor(p);
    while (match(p, TOK_PIPE)) {
        Expr *b = new_expr(EXPR_BINARY, e->line);
        b->u.bin.op = TOK_PIPE; b->u.bin.lhs = e; b->u.bin.rhs = parse_bitxor(p);
        e = b;
    }
    return e;
}

static Expr *parse_logand(Parser *p) {
    Expr *e = parse_bitor(p);
    while (match(p, TOK_ANDAND)) {
        Expr *b = new_expr(EXPR_BINARY, e->line);
        b->u.bin.op = TOK_ANDAND; b->u.bin.lhs = e; b->u.bin.rhs = parse_bitor(p);
        e = b;
    }
    return e;
}

static Expr *parse_logor(Parser *p) {
    Expr *e = parse_logand(p);
    while (match(p, TOK_OROR)) {
        Expr *b = new_expr(EXPR_BINARY, e->line);
        b->u.bin.op = TOK_OROR; b->u.bin.lhs = e; b->u.bin.rhs = parse_logand(p);
        e = b;
    }
    return e;
}

static Expr *parse_ternary(Parser *p) {
    Expr *e = parse_logor(p);
    if (match(p, TOK_QUEST)) {
        Expr *then_e = parse_expr(p);
        expect(p, TOK_COLON, "':'");
        Expr *else_e = parse_ternary(p);
        Expr *t = new_expr(EXPR_TERNARY, e->line);
        t->u.tern.cond = e; t->u.tern.then_e = then_e; t->u.tern.else_e = else_e;
        return t;
    }
    return e;
}

static bool is_assign_op(TokenKind k) {
    return k == TOK_EQ || k == TOK_PLUSEQ || k == TOK_MINUSEQ || k == TOK_STAREQ ||
           k == TOK_SLASHEQ || k == TOK_PERCENTEQ || k == TOK_AMPEQ || k == TOK_PIPEEQ ||
           k == TOK_CARETEQ || k == TOK_LSHIFTEQ || k == TOK_RSHIFTEQ || k == TOK_URSHIFTEQ;
}

static bool looks_like_lambda_parens(Parser *p) {
    if (!check(p, TOK_LPAREN)) return false;
    int i = 1, depth = 1;
    while (depth > 0 && peek_at(p, i)->kind != TOK_EOF) {
        TokenKind tk = peek_at(p, i)->kind;
        if (tk == TOK_LPAREN) depth++;
        else if (tk == TOK_RPAREN) depth--;
        i++;
    }
    return depth == 0 && peek_at(p, i)->kind == TOK_ARROW;
}

static Expr *parse_lambda(Parser *p) {
    int line = peek(p)->line;
    int cap = 4, np = 0;
    Param *params = xmalloc((size_t)cap * sizeof(Param));
    bool params_typed = false;

    if (check(p, TOK_IDENT) && peek_at(p, 1)->kind == TOK_ARROW) {
        Token *id = advance(p);
        params[np].ty = NULL;
        params[np].name = xstrdup(id->text);
        params[np].is_varargs = false;
        np++;
        advance(p); /* -> */
    } else {
        expect(p, TOK_LPAREN, "'('");
        if (!match(p, TOK_RPAREN)) {
            TokenKind k0 = peek(p)->kind;
            if (k0 == TOK_KW_FINAL || k0 == TOK_KW_VAR || (is_prim_token(k0) && k0 != TOK_KW_VOID)) {
                params_typed = true;
            } else if (k0 == TOK_IDENT) {
                TokenKind k1 = peek_at(p, 1)->kind;
                if (k1 == TOK_IDENT || k1 == TOK_DOT || k1 == TOK_LT || k1 == TOK_LBRACK) {
                    params_typed = true;
                }
            }
            do {
                if (np >= cap) { cap *= 2; params = xrealloc(params, (size_t)cap * sizeof(Param)); }
                if (params_typed) {
                    match(p, TOK_KW_FINAL);
                    Type *pty = parse_type(p);
                    if (pty->kind == TY_VAR) pty = NULL;
                    bool va = match(p, TOK_ELLIPSIS);
                    if (va) pty = make_array_type(pty ? pty : make_class_type("java/lang/Object"), 1);
                    Token *pname = expect(p, TOK_IDENT, "parameter name");
                    params[np].ty = pty;
                    params[np].name = xstrdup(pname->text);
                    params[np].is_varargs = va;
                    np++;
                } else {
                    Token *pname = expect(p, TOK_IDENT, "parameter name");
                    params[np].ty = NULL;
                    params[np].name = xstrdup(pname->text);
                    params[np].is_varargs = false;
                    np++;
                }
            } while (match(p, TOK_COMMA));
            expect(p, TOK_RPAREN, "')'");
        }
        expect(p, TOK_ARROW, "'->'");
    }

    Expr *e = new_expr(EXPR_LAMBDA, line);
    e->u.lambda.params = params;
    e->u.lambda.nparams = np;
    e->u.lambda.params_typed = params_typed;
    if (check(p, TOK_LBRACE)) {
        e->u.lambda.body_stmt = parse_block(p);
    } else {
        e->u.lambda.body_expr = parse_expr(p);
    }
    return e;
}

static Expr *parse_expr(Parser *p) {
    if ((check(p, TOK_IDENT) && peek_at(p, 1)->kind == TOK_ARROW) || looks_like_lambda_parens(p)) {
        return parse_lambda(p);
    }
    Expr *e = parse_ternary(p);
    if (is_assign_op(peek(p)->kind)) {
        TokenKind op = advance(p)->kind;
        Expr *a = new_expr(EXPR_ASSIGN, e->line);
        a->u.bin.op = op; a->u.bin.lhs = e; a->u.bin.rhs = parse_expr(p);
        return a;
    }
    return e;
}

static bool looks_like_var_decl(Parser *p) {
    int i = 0;
    if (peek_at(p, i)->kind == TOK_KW_FINAL) return true;
    TokenKind k = peek_at(p, i)->kind;
    if (k == TOK_KW_VAR) return true;
    if (is_prim_token(k) && k != TOK_KW_VOID) return true;
    if (k == TOK_IDENT) {
        i++;
        while (peek_at(p, i)->kind == TOK_DOT && peek_at(p, i + 1)->kind == TOK_IDENT) i += 2;
        if (peek_at(p, i)->kind == TOK_LT) {
            int depth = 1; i++;
            while (depth > 0 && peek_at(p, i)->kind != TOK_EOF) {
                if (peek_at(p, i)->kind == TOK_LT) depth++;
                else if (peek_at(p, i)->kind == TOK_GT) depth--;
                else if (peek_at(p, i)->kind == TOK_RSHIFT) depth -= 2;
                else if (peek_at(p, i)->kind == TOK_SEMI) return false;
                i++;
            }
        }
        while (peek_at(p, i)->kind == TOK_LBRACK && peek_at(p, i + 1)->kind == TOK_RBRACK) i += 2;
        if (peek_at(p, i)->kind == TOK_IDENT) return true;
    }
    return false;
}

static Stmt *parse_var_decl_stmt(Parser *p, bool consume_semi) {
    int line = peek(p)->line;
    bool is_final = match(p, TOK_KW_FINAL);
    Type *base = parse_type(p);

    Stmt *blk = new_stmt(STMT_BLOCK, line);
    int cap = 4, n = 0;
    Stmt **stmts = xmalloc((size_t)cap * sizeof(Stmt *));

    do {
        Token *name = expect(p, TOK_IDENT, "variable name");
        Type *vty = base;
        int extra_dims = 0;
        while (check(p, TOK_LBRACK) && peek_at(p, 1)->kind == TOK_RBRACK) {
            advance(p); advance(p); extra_dims++;
        }
        if (extra_dims > 0) {
            if (vty->kind == TY_ARRAY) vty = make_array_type(vty->elem, vty->dims + extra_dims);
            else vty = make_array_type(vty, extra_dims);
        }
        Expr *init = NULL;
        if (match(p, TOK_EQ)) {
            if (check(p, TOK_LBRACE)) {
                Expr *ai = parse_array_init(p);
                Expr *na = new_expr(EXPR_NEW_ARRAY, line);
                na->u.new_arr.elem_ty = vty->kind == TY_ARRAY ? vty->elem : vty;
                na->u.new_arr.ndims = vty->kind == TY_ARRAY ? vty->dims : 1;
                na->u.new_arr.init = ai;
                init = na;
            } else {
                init = parse_expr(p);
            }
        }
        Stmt *vs = new_stmt(STMT_VAR, line);
        vs->u.var.ty = vty;
        vs->u.var.name = xstrdup(name->text);
        vs->u.var.init = init;
        vs->u.var.is_final = is_final;
        if (n >= cap) { cap *= 2; stmts = xrealloc(stmts, (size_t)cap * sizeof(Stmt *)); }
        stmts[n++] = vs;
    } while (match(p, TOK_COMMA));

    if (consume_semi) expect(p, TOK_SEMI, "';'");
    if (n == 1) {
        Stmt *single = stmts[0];
        free(stmts);
        free(blk);
        return single;
    }
    blk->u.block.stmts = stmts;
    blk->u.block.nstmts = n;
    return blk;
}

static Stmt *parse_block(Parser *p) {
    int line = peek(p)->line;
    expect(p, TOK_LBRACE, "'{'");
    Stmt *blk = new_stmt(STMT_BLOCK, line);
    int cap = 16, n = 0;
    Stmt **stmts = xmalloc((size_t)cap * sizeof(Stmt *));
    while (!check(p, TOK_RBRACE) && !check(p, TOK_EOF)) {
        if (n >= cap) { cap *= 2; stmts = xrealloc(stmts, (size_t)cap * sizeof(Stmt *)); }
        stmts[n++] = parse_stmt(p);
    }
    expect(p, TOK_RBRACE, "'}'");
    blk->u.block.stmts = stmts;
    blk->u.block.nstmts = n;
    return blk;
}

static Stmt *parse_stmt(Parser *p) {
    int line = peek(p)->line;
    if (check(p, TOK_LBRACE)) return parse_block(p);
    if (match(p, TOK_SEMI)) return new_stmt(STMT_EMPTY, line);

    if (match(p, TOK_KW_IF)) {
        expect(p, TOK_LPAREN, "'('");
        Expr *cond = parse_expr(p);
        expect(p, TOK_RPAREN, "')'");
        Stmt *then_s = parse_stmt(p);
        Stmt *else_s = match(p, TOK_KW_ELSE) ? parse_stmt(p) : NULL;
        Stmt *s = new_stmt(STMT_IF, line);
        s->u.if_s.cond = cond; s->u.if_s.then_s = then_s; s->u.if_s.else_s = else_s;
        return s;
    }
    if (match(p, TOK_KW_WHILE)) {
        expect(p, TOK_LPAREN, "'('");
        Expr *cond = parse_expr(p);
        expect(p, TOK_RPAREN, "')'");
        Stmt *body = parse_stmt(p);
        Stmt *s = new_stmt(STMT_WHILE, line);
        s->u.while_s.cond = cond; s->u.while_s.body = body;
        return s;
    }
    if (match(p, TOK_KW_DO)) {
        Stmt *body = parse_stmt(p);
        expect(p, TOK_KW_WHILE, "'while'");
        expect(p, TOK_LPAREN, "'('");
        Expr *cond = parse_expr(p);
        expect(p, TOK_RPAREN, "')'");
        expect(p, TOK_SEMI, "';'");
        Stmt *s = new_stmt(STMT_DO, line);
        s->u.while_s.cond = cond; s->u.while_s.body = body;
        return s;
    }
    if (match(p, TOK_KW_FOR)) {
        expect(p, TOK_LPAREN, "'('");
        if (looks_like_var_decl(p)) {
            int save = p->pos;
            match(p, TOK_KW_FINAL);
            Type *ty = parse_type(p);
            if (check(p, TOK_IDENT) && peek_at(p, 1)->kind == TOK_COLON) {
                Token *var = advance(p);
                advance(p);
                Expr *iter = parse_expr(p);
                expect(p, TOK_RPAREN, "')'");
                Stmt *body = parse_stmt(p);
                Stmt *s = new_stmt(STMT_FOREACH, line);
                s->u.foreach_s.ty = ty;
                s->u.foreach_s.name = xstrdup(var->text);
                s->u.foreach_s.iter = iter;
                s->u.foreach_s.body = body;
                return s;
            }
            p->pos = save;
        }
        Stmt *init = NULL;
        if (!check(p, TOK_SEMI)) {
            if (looks_like_var_decl(p)) {
                init = parse_var_decl_stmt(p, false);
            } else {
                init = new_stmt(STMT_EXPR, peek(p)->line);
                init->u.expr.expr = parse_expr(p);
            }
        }
        expect(p, TOK_SEMI, "';'");
        Expr *cond = check(p, TOK_SEMI) ? NULL : parse_expr(p);
        expect(p, TOK_SEMI, "';'");
        Expr *update = check(p, TOK_RPAREN) ? NULL : parse_expr(p);
        expect(p, TOK_RPAREN, "')'");
        Stmt *body = parse_stmt(p);
        Stmt *s = new_stmt(STMT_FOR, line);
        s->u.for_s.init = init; s->u.for_s.cond = cond;
        s->u.for_s.update = update; s->u.for_s.body = body;
        return s;
    }
    if (match(p, TOK_KW_SWITCH)) {
        expect(p, TOK_LPAREN, "'('");
        Expr *expr = parse_expr(p);
        expect(p, TOK_RPAREN, "')'");
        SwitchCase *cases = NULL; int ncases = 0;
        parse_switch_cases(p, &cases, &ncases);
        Stmt *s = new_stmt(STMT_SWITCH, line);
        s->u.switch_s.expr = expr; s->u.switch_s.cases = cases; s->u.switch_s.ncases = ncases;
        return s;
    }
    if (match(p, TOK_KW_BREAK)) { expect(p, TOK_SEMI, "';'"); return new_stmt(STMT_BREAK, line); }
    if (match(p, TOK_KW_CONTINUE)) { expect(p, TOK_SEMI, "';'"); return new_stmt(STMT_CONTINUE, line); }
    if (match(p, TOK_KW_RETURN)) {
        Stmt *s = new_stmt(STMT_RETURN, line);
        s->u.ret.expr = check(p, TOK_SEMI) ? NULL : parse_expr(p);
        expect(p, TOK_SEMI, "';'");
        return s;
    }
    if (match(p, TOK_KW_YIELD)) {
        Stmt *s = new_stmt(STMT_YIELD, line);
        s->u.ret.expr = parse_expr(p);
        expect(p, TOK_SEMI, "';'");
        return s;
    }
    if (match(p, TOK_KW_THROW)) {
        Stmt *s = new_stmt(STMT_THROW, line);
        s->u.ret.expr = parse_expr(p);
        expect(p, TOK_SEMI, "';'");
        return s;
    }
    if (match(p, TOK_KW_ASSERT)) {
        Stmt *s = new_stmt(STMT_ASSERT, line);
        s->u.assert_s.cond = parse_expr(p);
        s->u.assert_s.msg = match(p, TOK_COLON) ? parse_expr(p) : NULL;
        expect(p, TOK_SEMI, "';'");
        return s;
    }
    if (match(p, TOK_KW_SYNCHRONIZED)) {
        expect(p, TOK_LPAREN, "'('");
        Expr *lock = parse_expr(p);
        expect(p, TOK_RPAREN, "')'");
        Stmt *body = parse_block(p);
        Stmt *s = new_stmt(STMT_SYNCHRONIZED, line);
        s->u.sync_s.lock = lock;
        s->u.sync_s.body = body;
        return s;
    }
    if (match(p, TOK_KW_TRY)) {
        int rcap = 4, nr = 0;
        TryResource *resources = NULL;
        if (match(p, TOK_LPAREN)) {
            resources = xmalloc((size_t)rcap * sizeof(TryResource));
            while (!check(p, TOK_RPAREN) && !check(p, TOK_EOF)) {
                match(p, TOK_KW_FINAL);
                Type *rty = parse_type(p);
                Token *rname = expect(p, TOK_IDENT, "resource variable");
                expect(p, TOK_EQ, "'='");
                Expr *rinit = parse_expr(p);
                if (nr >= rcap) { rcap *= 2; resources = xrealloc(resources, (size_t)rcap * sizeof(TryResource)); }
                resources[nr].ty = rty;
                resources[nr].name = xstrdup(rname->text);
                resources[nr].init = rinit;
                nr++;
                if (!match(p, TOK_SEMI)) break;
            }
            expect(p, TOK_RPAREN, "')'");
        }
        Stmt *try_b = parse_block(p);
        int cap = 4, nc = 0;
        CatchClause *catches = xmalloc((size_t)cap * sizeof(CatchClause));
        while (match(p, TOK_KW_CATCH)) {
            expect(p, TOK_LPAREN, "'('");
            Type *ety = parse_type(p);
            while (match(p, TOK_PIPE)) parse_type(p); /* multi-catch E1 | E2 */
            Token *v = expect(p, TOK_IDENT, "exception variable");
            expect(p, TOK_RPAREN, "')'");
            Stmt *cb = parse_block(p);
            if (nc >= cap) { cap *= 2; catches = xrealloc(catches, (size_t)cap * sizeof(CatchClause)); }
            catches[nc].exc_ty = ety;
            catches[nc].var_name = xstrdup(v->text);
            catches[nc].body = cb;
            nc++;
        }
        Stmt *fin = match(p, TOK_KW_FINALLY) ? parse_block(p) : NULL;
        Stmt *s = new_stmt(STMT_TRY, line);
        s->u.try_s.resources = resources; s->u.try_s.nresources = nr;
        s->u.try_s.try_b = try_b; s->u.try_s.catches = catches;
        s->u.try_s.ncatches = nc; s->u.try_s.finally_b = fin;
        return s;
    }
    if (looks_like_var_decl(p)) {
        return parse_var_decl_stmt(p, true);
    }

    Stmt *s = new_stmt(STMT_EXPR, line);
    s->u.expr.expr = parse_expr(p);
    expect(p, TOK_SEMI, "';'");
    return s;
}

static void parse_param_list(Parser *p, Param **out_params, int *out_np) {
    expect(p, TOK_LPAREN, "'('");
    int pcap = 4, np = 0;
    Param *params = xmalloc((size_t)pcap * sizeof(Param));
    if (!check(p, TOK_RPAREN)) {
        do {
            match(p, TOK_KW_FINAL);
            Type *pty = parse_type(p);
            bool is_varargs = match(p, TOK_ELLIPSIS);
            if (is_varargs) {
                pty = (pty->kind == TY_ARRAY) ? make_array_type(pty->elem, pty->dims + 1) : make_array_type(pty, 1);
            }
            Token *pname = expect(p, TOK_IDENT, "parameter name");
            if (check(p, TOK_LBRACK) && peek_at(p, 1)->kind == TOK_RBRACK) {
                advance(p); advance(p);
                pty = (pty->kind == TY_ARRAY) ? make_array_type(pty->elem, pty->dims + 1) : make_array_type(pty, 1);
            }
            if (np >= pcap) { pcap *= 2; params = xrealloc(params, (size_t)pcap * sizeof(Param)); }
            params[np].ty = pty;
            params[np].name = xstrdup(pname->text);
            params[np].is_varargs = is_varargs;
            np++;
        } while (match(p, TOK_COMMA));
    }
    expect(p, TOK_RPAREN, "')'");
    *out_params = params;
    *out_np = np;
}

static void parse_class_member(Parser *p, CompilationUnit *cu, int cd_idx) {
    #define CD (&cu->classes[cd_idx])
    bool is_pub = false, is_priv = false, is_prot = false;
    bool is_stat = false, is_fin = false, is_abs = false, is_def = false;
    while (true) {
        if (match(p, TOK_KW_PUBLIC)) is_pub = true;
        else if (match(p, TOK_KW_PRIVATE)) is_priv = true;
        else if (match(p, TOK_KW_PROTECTED)) is_prot = true;
        else if (match(p, TOK_KW_STATIC)) is_stat = true;
        else if (match(p, TOK_KW_FINAL)) is_fin = true;
        else if (match(p, TOK_KW_ABSTRACT)) is_abs = true;
        else if (match(p, TOK_KW_DEFAULT)) is_def = true;
        else if (match(p, TOK_KW_SYNCHRONIZED) || match(p, TOK_KW_SEALED)) {}
        else break;
    }

    if (check(p, TOK_LBRACE)) {
        Stmt *blk = parse_block(p);
        if (is_stat) {
            CD->methods = xrealloc(CD->methods, (size_t)(CD->nmethods + 1) * sizeof(MethodDecl));
            MethodDecl *m = &CD->methods[CD->nmethods++];
            memset(m, 0, sizeof(MethodDecl));
            m->name = xstrdup("<clinit>");
            m->ret_ty = make_prim_type(TY_VOID);
            m->is_static = true;
            m->body = blk;
            m->line = blk->line;
        } else {
            CD->init_blocks = xrealloc(CD->init_blocks, (size_t)(CD->ninit_blocks + 1) * sizeof(Stmt *));
            CD->init_blocks[CD->ninit_blocks++] = blk;
        }
        return;
    }

    if (check(p, TOK_KW_CLASS) || check(p, TOK_KW_INTERFACE) || check(p, TOK_KW_ENUM) || check(p, TOK_KW_RECORD)) {
        char *outer = xstrdup(CD->name);
        bool outer_iface = CD->is_interface;
        parse_type_decl(p, cu, outer, outer_iface, is_pub, is_stat, is_abs, is_fin);
        free(outer);
        return;
    }

    int line = peek(p)->line;
    const char *simple_name = strrchr(CD->name, '$');
    simple_name = simple_name ? simple_name + 1 : CD->name;

    /* Record compact constructor: RecordName { ... } */
    if (CD->is_record && check(p, TOK_IDENT) && strcmp(peek(p)->text, simple_name) == 0 &&
        peek_at(p, 1)->kind == TOK_LBRACE) {
        advance(p);
        Stmt *body = parse_block(p);
        CD->methods = xrealloc(CD->methods, (size_t)(CD->nmethods + 1) * sizeof(MethodDecl));
        MethodDecl *m = &CD->methods[CD->nmethods++];
        memset(m, 0, sizeof(MethodDecl));
        m->name = xstrdup("<init>");
        m->ret_ty = make_prim_type(TY_VOID);
        m->params = CD->record_components;
        m->nparams = CD->nrecord_components;
        m->is_public = true; m->is_ctor = true; m->body = body; m->line = line;
        return;
    }

    /* Constructor: ClassName(...) */
    if (check(p, TOK_IDENT) && strcmp(peek(p)->text, simple_name) == 0 &&
        peek_at(p, 1)->kind == TOK_LPAREN) {
        advance(p);
        Param *params = NULL; int np = 0;
        parse_param_list(p, &params, &np);
        if (match(p, TOK_KW_THROWS)) {
            do { parse_type(p); } while (match(p, TOK_COMMA));
        }
        Stmt *body = parse_block(p);
        CD->methods = xrealloc(CD->methods, (size_t)(CD->nmethods + 1) * sizeof(MethodDecl));
        MethodDecl *m = &CD->methods[CD->nmethods++];
        memset(m, 0, sizeof(MethodDecl));
        m->name = xstrdup("<init>");
        m->ret_ty = make_prim_type(TY_VOID);
        m->params = params; m->nparams = np;
        m->is_public = is_pub; m->is_private = is_priv; m->is_protected = is_prot;
        m->is_ctor = true; m->body = body; m->line = line;
        return;
    }

    Type *ty = parse_type(p);
    Token *name = expect(p, TOK_IDENT, "member name");

    if (check(p, TOK_LPAREN)) {
        Param *params = NULL; int np = 0;
        parse_param_list(p, &params, &np);
        if (match(p, TOK_KW_THROWS)) {
            do { parse_type(p); } while (match(p, TOK_COMMA));
        }
        Stmt *body = match(p, TOK_SEMI) ? NULL : parse_block(p);
        CD->methods = xrealloc(CD->methods, (size_t)(CD->nmethods + 1) * sizeof(MethodDecl));
        MethodDecl *m = &CD->methods[CD->nmethods++];
        memset(m, 0, sizeof(MethodDecl));
        m->name = xstrdup(name->text);
        m->ret_ty = ty;
        m->params = params; m->nparams = np;
        m->is_public = is_pub || CD->is_interface; m->is_private = is_priv; m->is_protected = is_prot;
        m->is_static = is_stat; m->is_final = is_fin; m->is_abstract = is_abs; m->is_default = is_def;
        m->body = body; m->line = line;
    } else {
        while (true) {
            Type *fty = ty;
            int extra = 0;
            while (check(p, TOK_LBRACK) && peek_at(p, 1)->kind == TOK_RBRACK) {
                advance(p); advance(p); extra++;
            }
            if (extra > 0) {
                fty = (fty->kind == TY_ARRAY) ? make_array_type(fty->elem, fty->dims + extra) : make_array_type(fty, extra);
            }
            Expr *init = NULL;
            if (match(p, TOK_EQ)) {
                if (check(p, TOK_LBRACE)) {
                    Expr *ai = parse_array_init(p);
                    Expr *na = new_expr(EXPR_NEW_ARRAY, line);
                    na->u.new_arr.elem_ty = fty->kind == TY_ARRAY ? fty->elem : fty;
                    na->u.new_arr.ndims = fty->kind == TY_ARRAY ? fty->dims : 1;
                    na->u.new_arr.init = ai;
                    init = na;
                } else {
                    init = parse_expr(p);
                }
            }
            CD->fields = xrealloc(CD->fields, (size_t)(CD->nfields + 1) * sizeof(FieldDecl));
            FieldDecl *f = &CD->fields[CD->nfields++];
            memset(f, 0, sizeof(FieldDecl));
            f->name = xstrdup(name->text);
            f->ty = fty;
            f->init = init;
            f->is_public = is_pub; f->is_private = is_priv; f->is_protected = is_prot;
            f->is_static = is_stat; f->is_final = is_fin;
            f->line = line;
            if (!match(p, TOK_COMMA)) break;
            name = expect(p, TOK_IDENT, "field name");
        }
        expect(p, TOK_SEMI, "';'");
    }
}

static char *derive_class_name_from_file(const char *filename) {
    const char *base = strrchr(filename, '/');
    base = base ? base + 1 : filename;
    const char *dot = strrchr(base, '.');
    size_t len = dot ? (size_t)(dot - base) : strlen(base);
    return xstrndup(base, len);
}


#undef CD
static int parse_type_decl(Parser *p, CompilationUnit *cu, const char *outer_name, bool outer_is_iface,
                           bool is_pub, bool is_stat, bool is_abs, bool is_fin) {
    bool is_iface = false, is_enum = false, is_record = false;
    if (match(p, TOK_KW_INTERFACE)) is_iface = true;
    else if (match(p, TOK_KW_ENUM)) is_enum = true;
    else if (match(p, TOK_KW_RECORD)) is_record = true;
    else expect(p, TOK_KW_CLASS, "'class'");

    int line = peek(p)->line;
    Token *cname = expect(p, TOK_IDENT, "class name");

    if (check(p, TOK_LT)) {
        int depth = 1; advance(p);
        while (depth > 0 && !check(p, TOK_EOF)) {
            if (check(p, TOK_LT)) depth++;
            else if (check(p, TOK_GT)) depth--;
            else if (check(p, TOK_RSHIFT)) depth -= 2;
            advance(p);
        }
    }

    char full_name[512];
    if (outer_name && outer_name[0]) snprintf(full_name, sizeof(full_name), "%s$%s", outer_name, cname->text);
    else snprintf(full_name, sizeof(full_name), "%s", cname->text);

    int cd_idx = cu->nclasses;
    cu->classes = xrealloc(cu->classes, (size_t)(cu->nclasses + 1) * sizeof(ClassDecl));
    ClassDecl *cd = &cu->classes[cu->nclasses++];
    memset(cd, 0, sizeof(ClassDecl));
    cd->name = xstrdup(full_name);
    cd->is_public = is_pub || outer_is_iface;
    cd->is_abstract = is_abs || is_iface;
    cd->is_final = is_fin || is_record || is_enum;
    cd->is_interface = is_iface;
    cd->is_enum = is_enum;
    cd->is_record = is_record;
    cd->is_static_nested = outer_name ? (is_stat || is_iface || is_enum || is_record || outer_is_iface) : false;
    cd->outer_name = outer_name ? xstrdup(outer_name) : NULL;
    cd->line = line;

    if (is_record) {
        parse_param_list(p, &cd->record_components, &cd->nrecord_components);
    }

    if (match(p, TOK_KW_EXTENDS)) {
        if (is_iface) {
            do {
                Type *iface = parse_base_type(p);
                cd->interfaces = xrealloc(cd->interfaces, (size_t)(cd->ninterfaces + 1) * sizeof(char *));
                cd->interfaces[cd->ninterfaces++] = xstrdup(iface->name);
            } while (match(p, TOK_COMMA));
        } else {
            Type *sup = parse_base_type(p);
            cd->super_name = xstrdup(sup->name);
        }
    }
    if (match(p, TOK_KW_IMPLEMENTS)) {
        do {
            Type *iface = parse_base_type(p);
            cd->interfaces = xrealloc(cd->interfaces, (size_t)(cd->ninterfaces + 1) * sizeof(char *));
            cd->interfaces[cd->ninterfaces++] = xstrdup(iface->name);
        } while (match(p, TOK_COMMA));
    }
    if (match(p, TOK_KW_PERMITS)) {
        do { parse_base_type(p); } while (match(p, TOK_COMMA));
    }

    expect(p, TOK_LBRACE, "'{'");

    if (is_enum) {
        int ecap = 16, ne = 0;
        cd->enum_constants = xmalloc((size_t)ecap * sizeof(char *));
        while (!check(p, TOK_RBRACE) && !check(p, TOK_SEMI) && !check(p, TOK_EOF)) {
            Token *ec = expect(p, TOK_IDENT, "enum constant");
            if (ne >= ecap) { ecap *= 2; cd->enum_constants = xrealloc(cd->enum_constants, (size_t)ecap * sizeof(char *)); }
            cd->enum_constants[ne++] = xstrdup(ec->text);
            if (check(p, TOK_LPAREN)) {
                Expr **a = NULL; int na = 0; parse_arg_list(p, &a, &na);
            }
            if (!match(p, TOK_COMMA)) break;
        }
        cd->nenum_constants = ne;
        match(p, TOK_SEMI);
    }

    const char *saved_cls = p->cur_class_name;
    p->cur_class_name = cu->classes[cd_idx].name;
    while (!check(p, TOK_RBRACE) && !check(p, TOK_EOF)) {
        parse_class_member(p, cu, cd_idx);
    }
    expect(p, TOK_RBRACE, "'}'");
    p->cur_class_name = saved_cls;
    return cd_idx;
}

CompilationUnit *parse_unit(const char *filename, Token *toks, int ntoks) {
    CompilationUnit *cu = xcalloc(1, sizeof(CompilationUnit));
    cu->filename = xstrdup(filename);
    Parser parser = { filename, toks, ntoks, 0, cu, NULL, 0 };
    Parser *p = &parser;

    if (match(p, TOK_KW_PACKAGE)) {
        char pkg[512] = "";
        Token *id = expect(p, TOK_IDENT, "package name");
        strncat(pkg, id->text, sizeof(pkg) - 1);
        while (match(p, TOK_DOT)) {
            id = expect(p, TOK_IDENT, "package segment");
            strncat(pkg, ".", sizeof(pkg) - strlen(pkg) - 1);
            strncat(pkg, id->text, sizeof(pkg) - strlen(pkg) - 1);
        }
        expect(p, TOK_SEMI, "';'");
        cu->package_name = xstrdup(pkg);
    }

    while (match(p, TOK_KW_IMPORT)) {
        match(p, TOK_KW_STATIC);
        char imp[512] = "";
        Token *id = expect(p, TOK_IDENT, "import name");
        strncat(imp, id->text, sizeof(imp) - 1);
        while (match(p, TOK_DOT)) {
            if (match(p, TOK_STAR)) {
                strncat(imp, ".*", sizeof(imp) - strlen(imp) - 1);
                break;
            }
            id = expect(p, TOK_IDENT, "import segment");
            strncat(imp, ".", sizeof(imp) - strlen(imp) - 1);
            strncat(imp, id->text, sizeof(imp) - strlen(imp) - 1);
        }
        expect(p, TOK_SEMI, "';'");
        cu->imports = xrealloc(cu->imports, (size_t)(cu->nimports + 1) * sizeof(char *));
        cu->imports[cu->nimports++] = xstrdup(imp);
    }

    while (!check(p, TOK_EOF)) {
        int save = p->pos;
        bool is_pub = false, is_abs = false, is_fin = false;
        while (true) {
            if (match(p, TOK_KW_PUBLIC)) is_pub = true;
            else if (match(p, TOK_KW_ABSTRACT)) is_abs = true;
            else if (match(p, TOK_KW_FINAL)) is_fin = true;
            else if (match(p, TOK_KW_SEALED)) {}
            else if (match(p, TOK_KW_STATIC) || match(p, TOK_KW_PRIVATE) || match(p, TOK_KW_PROTECTED)) {}
            else break;
        }
        if (!check(p, TOK_KW_CLASS) && !check(p, TOK_KW_INTERFACE) &&
            !check(p, TOK_KW_ENUM) && !check(p, TOK_KW_RECORD)) {
            /* Java 25 Compact Source File (JEP 512): top-level methods/fields without class wrapper! */
            p->pos = save;
            cu->classes = xrealloc(cu->classes, (size_t)(cu->nclasses + 1) * sizeof(ClassDecl));
            int cd_idx = cu->nclasses;
            ClassDecl *cd = &cu->classes[cu->nclasses++];
            memset(cd, 0, sizeof(ClassDecl));
            cd->name = derive_class_name_from_file(filename);
            cd->is_public = true;
            cd->line = peek(p)->line;
            p->cur_class_name = cd->name;
            while (!check(p, TOK_EOF)) {
                parse_class_member(p, cu, cd_idx);
            }
            p->cur_class_name = NULL;
            break;
        }
        parse_type_decl(p, cu, NULL, false, is_pub, false, is_abs, is_fin);
    }

    return cu;
}
