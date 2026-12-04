#include "javac.h"

typedef struct {
    const char *kw;
    TokenKind kind;
} KwEntry;

static const KwEntry KEYWORDS[] = {
    {"package", TOK_KW_PACKAGE}, {"import", TOK_KW_IMPORT},
    {"public", TOK_KW_PUBLIC}, {"private", TOK_KW_PRIVATE}, {"protected", TOK_KW_PROTECTED},
    {"static", TOK_KW_STATIC}, {"final", TOK_KW_FINAL}, {"abstract", TOK_KW_ABSTRACT},
    {"class", TOK_KW_CLASS}, {"interface", TOK_KW_INTERFACE},
    {"enum", TOK_KW_ENUM}, {"record", TOK_KW_RECORD},
    {"sealed", TOK_KW_SEALED}, {"permits", TOK_KW_PERMITS},
    {"extends", TOK_KW_EXTENDS}, {"implements", TOK_KW_IMPLEMENTS},
    {"void", TOK_KW_VOID}, {"boolean", TOK_KW_BOOLEAN}, {"byte", TOK_KW_BYTE},
    {"short", TOK_KW_SHORT}, {"char", TOK_KW_CHAR}, {"int", TOK_KW_INT},
    {"long", TOK_KW_LONG}, {"float", TOK_KW_FLOAT}, {"double", TOK_KW_DOUBLE},
    {"var", TOK_KW_VAR},
    {"if", TOK_KW_IF}, {"else", TOK_KW_ELSE}, {"while", TOK_KW_WHILE},
    {"do", TOK_KW_DO}, {"for", TOK_KW_FOR}, {"switch", TOK_KW_SWITCH},
    {"case", TOK_KW_CASE}, {"default", TOK_KW_DEFAULT}, {"yield", TOK_KW_YIELD},
    {"break", TOK_KW_BREAK}, {"continue", TOK_KW_CONTINUE}, {"return", TOK_KW_RETURN},
    {"new", TOK_KW_NEW}, {"this", TOK_KW_THIS}, {"super", TOK_KW_SUPER},
    {"true", TOK_KW_TRUE}, {"false", TOK_KW_FALSE}, {"null", TOK_KW_NULL},
    {"instanceof", TOK_KW_INSTANCEOF}, {"try", TOK_KW_TRY}, {"catch", TOK_KW_CATCH},
    {"finally", TOK_KW_FINALLY}, {"throw", TOK_KW_THROW}, {"throws", TOK_KW_THROWS},
    {"assert", TOK_KW_ASSERT}, {"synchronized", TOK_KW_SYNCHRONIZED},
    {NULL, TOK_EOF}
};

static TokenKind lookup_kw(const char *s, size_t len) {
    for (int i = 0; KEYWORDS[i].kw; i++) {
        if (strlen(KEYWORDS[i].kw) == len && memcmp(KEYWORDS[i].kw, s, len) == 0) {
            return KEYWORDS[i].kind;
        }
    }
    return TOK_IDENT;
}

static int hex_val(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int read_escape(const char **pp) {
    const char *p = *pp;
    char c = *p++;
    int val = c;
    switch (c) {
        case 'n': val = '\n'; break;
        case 't': val = '\t'; break;
        case 'r': val = '\r'; break;
        case 'b': val = '\b'; break;
        case 'f': val = '\f'; break;
        case 's': val = ' '; break;
        case '\\': val = '\\'; break;
        case '\'': val = '\''; break;
        case '"': val = '"'; break;
        case '0': case '1': case '2': case '3':
        case '4': case '5': case '6': case '7': {
            val = c - '0';
            for (int k = 0; k < 2 && *p >= '0' && *p <= '7'; k++) {
                val = val * 8 + (*p++ - '0');
            }
            break;
        }
        case 'u': {
            int u = 0;
            for (int k = 0; k < 4; k++) {
                int h = hex_val(*p);
                if (h < 0) break;
                u = (u << 4) | h;
                p++;
            }
            val = u;
            break;
        }
    }
    *pp = p;
    return val;
}

/* Strip common incidental indentation for Java 15+ text blocks */
static char *process_text_block(const char *raw, size_t raw_len) {
    /* Split into lines */
    int cap = 32, nlines = 0;
    char **lines = xmalloc((size_t)cap * sizeof(char *));
    const char *p = raw, *end = raw + raw_len;
    while (p <= end) {
        const char *nl = memchr(p, '\n', (size_t)(end - p));
        size_t len = nl ? (size_t)(nl - p) : (size_t)(end - p);
        if (len > 0 && p[len - 1] == '\r') len--;
        if (nlines >= cap) { cap *= 2; lines = xrealloc(lines, (size_t)cap * sizeof(char *)); }
        lines[nlines++] = xstrndup(p, len);
        if (!nl) break;
        p = nl + 1;
    }
    /* Compute minimum common whitespace across non-blank lines (and closing line) */
    int min_indent = 1000000;
    for (int i = 0; i < nlines; i++) {
        const char *s = lines[i];
        int ws = 0;
        while (s[ws] == ' ' || s[ws] == '\t') ws++;
        if (s[ws] != '\0' || i == nlines - 1) {
            if (ws < min_indent) min_indent = ws;
        }
    }
    if (min_indent == 1000000) min_indent = 0;

    size_t out_cap = raw_len + 16, out_len = 0;
    char *out = xmalloc(out_cap);
    for (int i = 0; i < nlines; i++) {
        const char *s = lines[i];
        int slen = (int)strlen(s);
        int start = (slen >= min_indent) ? min_indent : slen;
        int tend = slen;
        while (tend > start && (s[tend - 1] == ' ' || s[tend - 1] == '\t')) tend--;
        int copy_len = tend - start;
        if (out_len + (size_t)copy_len + 2 >= out_cap) {
            out_cap *= 2; out = xrealloc(out, out_cap);
        }
        memcpy(out + out_len, s + start, (size_t)copy_len);
        out_len += (size_t)copy_len;
        if (i + 1 < nlines) out[out_len++] = '\n';
        free(lines[i]);
    }
    free(lines);
    out[out_len] = '\0';
    return out;
}

Token *lex_file(const char *filename, const char *src, int *out_ntoks) {
    int cap = 1024;
    int n = 0;
    Token *toks = xmalloc((size_t)cap * sizeof(Token));

    const char *p = src;
    int line = 1, col = 1;

    while (*p) {
        char c = *p;
        if (c == ' ' || c == '\t' || c == '\r' || c == '\f') {
            p++; col++;
            continue;
        }
        if (c == '\n') {
            p++; line++; col = 1;
            continue;
        }
        if (c == '/' && p[1] == '/') {
            p += 2;
            while (*p && *p != '\n') p++;
            continue;
        }
        if (c == '/' && p[1] == '*') {
            p += 2; col += 2;
            while (*p && !(p[0] == '*' && p[1] == '/')) {
                if (*p == '\n') { line++; col = 1; } else { col++; }
                p++;
            }
            if (*p) { p += 2; col += 2; }
            continue;
        }

        if (n + 2 >= cap) {
            cap *= 2;
            toks = xrealloc(toks, (size_t)cap * sizeof(Token));
        }

        Token *t = &toks[n];
        memset(t, 0, sizeof(Token));
        t->line = line;
        t->col = col;

        /* Identifier or keyword */
        if (isalpha((unsigned char)c) || c == '_' || c == '$') {
            const char *start = p;
            while (isalnum((unsigned char)*p) || *p == '_' || *p == '$') {
                p++; col++;
            }
            size_t len = (size_t)(p - start);
            t->kind = lookup_kw(start, len);
            t->text = xstrndup(start, len);
            n++;
            continue;
        }

        /* Numeric literal */
        if (isdigit((unsigned char)c) || (c == '.' && isdigit((unsigned char)p[1]))) {
            const char *start = p;
            char clean[256];
            int ci = 0;
            bool is_float = false;
            bool is_double = false;
            bool is_long = false;
            int base = 10;

            if (p[0] == '0' && (p[1] == 'x' || p[1] == 'X')) {
                base = 16; p += 2; col += 2;
                while (isxdigit((unsigned char)*p) || *p == '_') {
                    if (*p != '_' && ci < 250) clean[ci++] = *p;
                    p++; col++;
                }
            } else if (p[0] == '0' && (p[1] == 'b' || p[1] == 'B')) {
                base = 2; p += 2; col += 2;
                while (*p == '0' || *p == '1' || *p == '_') {
                    if (*p != '_' && ci < 250) clean[ci++] = *p;
                    p++; col++;
                }
            } else {
                while (isdigit((unsigned char)*p) || *p == '_') {
                    if (*p != '_' && ci < 250) clean[ci++] = *p;
                    p++; col++;
                }
                if (*p == '.' && p[1] != '.') {
                    is_double = true;
                    if (ci < 250) clean[ci++] = *p;
                    p++; col++;
                    while (isdigit((unsigned char)*p) || *p == '_') {
                        if (*p != '_' && ci < 250) clean[ci++] = *p;
                        p++; col++;
                    }
                }
                if (*p == 'e' || *p == 'E') {
                    is_double = true;
                    if (ci < 250) clean[ci++] = *p;
                    p++; col++;
                    if (*p == '+' || *p == '-') {
                        if (ci < 250) clean[ci++] = *p;
                        p++; col++;
                    }
                    while (isdigit((unsigned char)*p) || *p == '_') {
                        if (*p != '_' && ci < 250) clean[ci++] = *p;
                        p++; col++;
                    }
                }
            }
            clean[ci] = '\0';

            if (*p == 'l' || *p == 'L') {
                is_long = true; p++; col++;
            } else if (*p == 'f' || *p == 'F') {
                is_float = true; is_double = false; p++; col++;
            } else if (*p == 'd' || *p == 'D') {
                is_double = true; p++; col++;
            }

            t->text = xstrndup(start, (size_t)(p - start));
            if (is_float) {
                t->kind = TOK_FLOAT_LIT;
                t->dval = strtod(clean, NULL);
            } else if (is_double) {
                t->kind = TOK_DOUBLE_LIT;
                t->dval = strtod(clean, NULL);
            } else if (is_long) {
                t->kind = TOK_LONG_LIT;
                t->ival = (int64_t)strtoull(clean, NULL, base);
            } else {
                t->kind = TOK_INT_LIT;
                t->ival = (int64_t)strtoull(clean, NULL, base);
            }
            n++;
            continue;
        }

        /* Char literal */
        if (c == '\'') {
            p++; col++;
            int val = 0;
            if (*p == '\\') {
                p++;
                val = read_escape(&p);
            } else if (*p && *p != '\'') {
                val = (unsigned char)*p++;
            }
            if (*p == '\'') { p++; col++; }
            else compile_error(filename, line, "unclosed character literal");
            t->kind = TOK_CHAR_LIT;
            t->ival = val;
            t->text = xstrdup("char");
            n++;
            continue;
        }

        /* Text block (""" ... """) */
        if (p[0] == '"' && p[1] == '"' && p[2] == '"') {
            p += 3; col += 3;
            while (*p == ' ' || *p == '\t' || *p == '\r') { p++; col++; }
            if (*p == '\n') { p++; line++; col = 1; }
            else compile_error(filename, line, "illegal text block open delimiter");
            size_t scap = 256, slen = 0;
            char *buf = xmalloc(scap);
            while (*p && !(p[0] == '"' && p[1] == '"' && p[2] == '"')) {
                int ch;
                if (*p == '\\') {
                    p++;
                    if (*p == '\n') { p++; line++; col = 1; continue; }
                    if (*p == '\r' && p[1] == '\n') { p += 2; line++; col = 1; continue; }
                    ch = read_escape(&p);
                } else {
                    ch = (unsigned char)*p++;
                    if (ch == '\n') { line++; col = 1; } else { col++; }
                }
                if (slen + 4 >= scap) { scap *= 2; buf = xrealloc(buf, scap); }
                buf[slen++] = (char)ch;
            }
            buf[slen] = '\0';
            if (p[0] == '"' && p[1] == '"' && p[2] == '"') { p += 3; col += 3; }
            else compile_error(filename, line, "unclosed text block");
            t->kind = TOK_STRING_LIT;
            t->text = process_text_block(buf, slen);
            t->ival = (int64_t)strlen(t->text);
            free(buf);
            n++;
            continue;
        }

        /* String literal */
        if (c == '"') {
            p++; col++;
            size_t scap = 64, slen = 0;
            char *buf = xmalloc(scap);
            while (*p && *p != '"' && *p != '\n') {
                int ch;
                if (*p == '\\') {
                    p++;
                    ch = read_escape(&p);
                } else {
                    ch = (unsigned char)*p++;
                }
                if (slen + 4 >= scap) {
                    scap *= 2;
                    buf = xrealloc(buf, scap);
                }
                buf[slen++] = (char)ch;
            }
            buf[slen] = '\0';
            if (*p == '"') { p++; col++; }
            else compile_error(filename, line, "unclosed string literal");
            t->kind = TOK_STRING_LIT;
            t->text = buf;
            t->ival = (int64_t)slen;
            n++;
            continue;
        }

        /* Operators & punctuation */
        #define MATCH3(a,b,c3,k) if (p[0]==(a) && p[1]==(b) && p[2]==(c3)) { t->kind=(k); t->text=xstrndup(p,3); p+=3; col+=3; n++; continue; }
        #define MATCH2(a,b,k)    if (p[0]==(a) && p[1]==(b)) { t->kind=(k); t->text=xstrndup(p,2); p+=2; col+=2; n++; continue; }
        #define MATCH1(a,k)      if (p[0]==(a)) { t->kind=(k); t->text=xstrndup(p,1); p++; col++; n++; continue; }

        if (p[0] == '>' && p[1] == '>' && p[2] == '>' && p[3] == '=') {
            t->kind = TOK_URSHIFTEQ; t->text = xstrndup(p, 4); p += 4; col += 4; n++; continue;
        }
        MATCH3('>', '>', '>', TOK_URSHIFT);
        MATCH3('<', '<', '=', TOK_LSHIFTEQ);
        MATCH3('>', '>', '=', TOK_RSHIFTEQ);
        MATCH3('.', '.', '.', TOK_ELLIPSIS);
        MATCH2('-', '>', TOK_ARROW);
        MATCH2(':', ':', TOK_COLONCOLON);
        MATCH2('+', '+', TOK_PLUSPLUS);
        MATCH2('-', '-', TOK_MINUSMINUS);
        MATCH2('=', '=', TOK_EQEQ);
        MATCH2('!', '=', TOK_NEQ);
        MATCH2('<', '=', TOK_LE);
        MATCH2('>', '=', TOK_GE);
        MATCH2('&', '&', TOK_ANDAND);
        MATCH2('|', '|', TOK_OROR);
        MATCH2('<', '<', TOK_LSHIFT);
        MATCH2('>', '>', TOK_RSHIFT);
        MATCH2('+', '=', TOK_PLUSEQ);
        MATCH2('-', '=', TOK_MINUSEQ);
        MATCH2('*', '=', TOK_STAREQ);
        MATCH2('/', '=', TOK_SLASHEQ);
        MATCH2('%', '=', TOK_PERCENTEQ);
        MATCH2('&', '=', TOK_AMPEQ);
        MATCH2('|', '=', TOK_PIPEEQ);
        MATCH2('^', '=', TOK_CARETEQ);

        MATCH1('(', TOK_LPAREN);
        MATCH1(')', TOK_RPAREN);
        MATCH1('{', TOK_LBRACE);
        MATCH1('}', TOK_RBRACE);
        MATCH1('[', TOK_LBRACK);
        MATCH1(']', TOK_RBRACK);
        MATCH1(';', TOK_SEMI);
        MATCH1(',', TOK_COMMA);
        MATCH1('.', TOK_DOT);
        MATCH1(':', TOK_COLON);
        MATCH1('?', TOK_QUEST);
        MATCH1('+', TOK_PLUS);
        MATCH1('-', TOK_MINUS);
        MATCH1('*', TOK_STAR);
        MATCH1('/', TOK_SLASH);
        MATCH1('%', TOK_PERCENT);
        MATCH1('=', TOK_EQ);
        MATCH1('<', TOK_LT);
        MATCH1('>', TOK_GT);
        MATCH1('!', TOK_BANG);
        MATCH1('&', TOK_AMP);
        MATCH1('|', TOK_PIPE);
        MATCH1('^', TOK_CARET);
        MATCH1('~', TOK_TILDE);

        /* Skip '@' annotations (including @Annotation(...)) */
        if (c == '@') {
            p++; col++;
            while (isalnum((unsigned char)*p) || *p == '_' || *p == '.') { p++; col++; }
            if (*p == '(') {
                int depth = 1; p++; col++;
                while (*p && depth > 0) {
                    if (*p == '(') depth++;
                    else if (*p == ')') depth--;
                    else if (*p == '\n') { line++; col = 0; }
                    p++; col++;
                }
            }
            continue;
        }

        compile_error(filename, line, "illegal character: '%c'", c);
        p++; col++;
    }

    toks[n].kind = TOK_EOF;
    toks[n].line = line;
    toks[n].col = col;
    toks[n].text = xstrdup("<EOF>");
    n++;

    *out_ntoks = n;
    return toks;
}
