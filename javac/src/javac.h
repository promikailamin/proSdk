#ifndef JAVAC_H
#define JAVAC_H

#include <stdint.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>

#define MAX_TOKENS 131072
#define MAX_STR 8192
#define MAX_PATHS 128

/* --- Tokens --- */
typedef enum {
    TOK_EOF = 0,
    TOK_IDENT,
    TOK_INT_LIT,
    TOK_LONG_LIT,
    TOK_FLOAT_LIT,
    TOK_DOUBLE_LIT,
    TOK_CHAR_LIT,
    TOK_STRING_LIT,
    /* Keywords */
    TOK_KW_PACKAGE, TOK_KW_IMPORT, TOK_KW_PUBLIC, TOK_KW_PRIVATE, TOK_KW_PROTECTED,
    TOK_KW_STATIC, TOK_KW_FINAL, TOK_KW_ABSTRACT, TOK_KW_CLASS, TOK_KW_INTERFACE,
    TOK_KW_ENUM, TOK_KW_RECORD, TOK_KW_SEALED, TOK_KW_PERMITS,
    TOK_KW_EXTENDS, TOK_KW_IMPLEMENTS, TOK_KW_VOID, TOK_KW_BOOLEAN, TOK_KW_BYTE,
    TOK_KW_SHORT, TOK_KW_CHAR, TOK_KW_INT, TOK_KW_LONG, TOK_KW_FLOAT, TOK_KW_DOUBLE,
    TOK_KW_VAR, TOK_KW_IF, TOK_KW_ELSE, TOK_KW_WHILE, TOK_KW_DO, TOK_KW_FOR,
    TOK_KW_SWITCH, TOK_KW_CASE, TOK_KW_DEFAULT, TOK_KW_YIELD,
    TOK_KW_BREAK, TOK_KW_CONTINUE, TOK_KW_RETURN,
    TOK_KW_NEW, TOK_KW_THIS, TOK_KW_SUPER, TOK_KW_TRUE, TOK_KW_FALSE, TOK_KW_NULL,
    TOK_KW_INSTANCEOF, TOK_KW_TRY, TOK_KW_CATCH, TOK_KW_FINALLY, TOK_KW_THROW,
    TOK_KW_THROWS, TOK_KW_ASSERT, TOK_KW_SYNCHRONIZED,
    /* Punctuation & Operators */
    TOK_LPAREN, TOK_RPAREN, TOK_LBRACE, TOK_RBRACE, TOK_LBRACK, TOK_RBRACK,
    TOK_SEMI, TOK_COMMA, TOK_DOT, TOK_ELLIPSIS, TOK_COLON, TOK_COLONCOLON,
    TOK_ARROW, TOK_QUEST,
    TOK_PLUS, TOK_MINUS, TOK_STAR, TOK_SLASH, TOK_PERCENT,
    TOK_PLUSPLUS, TOK_MINUSMINUS,
    TOK_EQ, TOK_EQEQ, TOK_NEQ, TOK_LT, TOK_LE, TOK_GT, TOK_GE,
    TOK_ANDAND, TOK_OROR, TOK_BANG,
    TOK_AMP, TOK_PIPE, TOK_CARET, TOK_TILDE, TOK_LSHIFT, TOK_RSHIFT, TOK_URSHIFT,
    TOK_PLUSEQ, TOK_MINUSEQ, TOK_STAREQ, TOK_SLASHEQ, TOK_PERCENTEQ,
    TOK_AMPEQ, TOK_PIPEEQ, TOK_CARETEQ, TOK_LSHIFTEQ, TOK_RSHIFTEQ, TOK_URSHIFTEQ
} TokenKind;

typedef struct {
    TokenKind kind;
    char *text;
    int64_t ival;
    double dval;
    int line;
    int col;
} Token;

/* --- Types --- */
typedef enum {
    TY_VOID = 0,
    TY_BOOLEAN,
    TY_BYTE,
    TY_SHORT,
    TY_CHAR,
    TY_INT,
    TY_LONG,
    TY_FLOAT,
    TY_DOUBLE,
    TY_NULL,
    TY_VAR,   /* Java 10+ 'var' inferred type */
    TY_CLASS,
    TY_ARRAY
} TypeKind;

typedef struct Type {
    TypeKind kind;
    char *name;        /* internal JVM name e.g. "java/lang/String" */
    struct Type *elem; /* for TY_ARRAY */
    int dims;
    struct Type **type_args;
    int ntype_args;
} Type;

/* --- AST --- */
typedef enum {
    EXPR_INT, EXPR_LONG, EXPR_FLOAT, EXPR_DOUBLE, EXPR_CHAR, EXPR_BOOL,
    EXPR_STRING, EXPR_NULL, EXPR_IDENT, EXPR_THIS, EXPR_SUPER,
    EXPR_BINARY, EXPR_UNARY, EXPR_POSTFIX, EXPR_TERNARY,
    EXPR_ASSIGN, EXPR_CALL, EXPR_MEMBER, EXPR_INDEX,
    EXPR_NEW, EXPR_NEW_ARRAY, EXPR_ARRAY_INIT, EXPR_CAST, EXPR_INSTANCEOF,
    EXPR_SWITCH, EXPR_LAMBDA, EXPR_METHOD_REF
} ExprKind;

typedef struct Expr Expr;
typedef struct Stmt Stmt;

typedef struct {
    bool is_default;
    bool is_arrow;
    Expr **labels; /* supports multiple labels: case 1, 2, 3 -> or strings */
    int nlabels;
    Stmt **stmts;
    int nstmts;
    Expr *arrow_expr; /* for case X -> expr; */
} SwitchCase;

struct Expr {
    ExprKind kind;
    int line;
    Type *ty; /* resolved type */
    union {
        int64_t ival;
        double dval;
        char *sval;
        struct { TokenKind op; Expr *lhs; Expr *rhs; } bin;
        struct { TokenKind op; Expr *sub; } un;
        struct { Expr *cond; Expr *then_e; Expr *else_e; } tern;
        struct { Expr *callee; Expr **args; int nargs; } call;
        struct { Expr *obj; char *field; } mem;
        struct { Expr *arr; Expr *idx; } idx;
        struct { Type *new_ty; Expr **args; int nargs; bool is_anon; int anon_class_idx; Expr *outer_expr; } new_obj;
        struct { Type *elem_ty; Expr **dims; int ndims; Expr *init; } new_arr;
        struct { Expr **elems; int nelems; } arr_init;
        struct { Type *cast_ty; Expr *sub; } cast;
        struct { Expr *sub; Type *check_ty; char *bind_var; } inst;
        struct { Expr *expr; SwitchCase *cases; int ncases; } sw_expr;
        struct {
            struct ParamTag *params_unused;
            void *params; int nparams; bool params_typed;
            Stmt *body_stmt; Expr *body_expr;
        } lambda;
        struct { Expr *lhs; char *method_name; Type *arr_ty; } mref;
    } u;
};

typedef enum {
    STMT_BLOCK, STMT_VAR, STMT_EXPR, STMT_IF, STMT_WHILE, STMT_DO,
    STMT_FOR, STMT_FOREACH, STMT_SWITCH, STMT_BREAK, STMT_CONTINUE,
    STMT_RETURN, STMT_YIELD, STMT_THROW, STMT_TRY, STMT_ASSERT,
    STMT_SYNCHRONIZED, STMT_EMPTY
} StmtKind;

typedef struct {
    Type *exc_ty;
    char *var_name;
    Stmt *body;
} CatchClause;

typedef struct {
    Type *ty;
    char *name;
    Expr *init;
} TryResource;

struct Stmt {
    StmtKind kind;
    int line;
    union {
        struct { Stmt **stmts; int nstmts; } block;
        struct { Type *ty; char *name; Expr *init; bool is_final; } var;
        struct { Expr *expr; } expr;
        struct { Expr *cond; Stmt *then_s; Stmt *else_s; } if_s;
        struct { Expr *cond; Stmt *body; } while_s;
        struct { Stmt *init; Expr *cond; Expr *update; Stmt *body; } for_s;
        struct { Type *ty; char *name; Expr *iter; Stmt *body; } foreach_s;
        struct { Expr *expr; SwitchCase *cases; int ncases; } switch_s;
        struct { Expr *expr; } ret;
        struct {
            TryResource *resources; int nresources;
            Stmt *try_b; CatchClause *catches; int ncatches; Stmt *finally_b;
        } try_s;
        struct { Expr *cond; Expr *msg; } assert_s;
        struct { Expr *lock; Stmt *body; } sync_s;
    } u;
};

typedef struct {
    Type *ty;
    char *name;
    bool is_varargs;
} Param;

typedef struct {
    char *name;
    Type *ret_ty; /* NULL for constructor */
    Param *params;
    int nparams;
    bool is_public, is_private, is_protected, is_static, is_final, is_abstract, is_default;
    bool is_ctor;
    Stmt *body;
    int line;
} MethodDecl;

typedef struct {
    char *name;
    Type *ty;
    Expr *init;
    bool is_public, is_private, is_protected, is_static, is_final;
    int line;
} FieldDecl;

typedef struct {
    char *name;
    char *super_name;
    char **interfaces;
    int ninterfaces;
    bool is_public, is_abstract, is_final, is_interface, is_enum, is_record;
    Param *record_components;
    int nrecord_components;
    char **enum_constants;
    int nenum_constants;
    FieldDecl *fields;
    int nfields;
    MethodDecl *methods;
    int nmethods;
    Stmt **init_blocks;
    int ninit_blocks;
    bool is_static_nested;
    bool is_anonymous;
    bool is_synthetic;
    char *outer_name;
    char *base_type_name;
    Expr **anon_args;
    int nanon_args;
    int line;
} ClassDecl;

typedef struct {
    char *filename;
    char *package_name; /* dot-separated or NULL */
    char **imports;     /* e.g. "java.util.Scanner" or "java.util.*" */
    int nimports;
    ClassDecl *classes;
    int nclasses;
} CompilationUnit;

/* --- Compiler Options --- */
typedef struct {
    char *out_dir;
    char *classpath[MAX_PATHS];
    int nclasspath;
    char *sourcepath[MAX_PATHS];
    int nsourcepath;
    int major_version;
    bool debug_info;
    bool nowarn;
    bool verbose;
    bool werror;
    int error_count;
    int warn_count;
} CompilerOpts;

extern CompilerOpts g_opts;

void *xmalloc(size_t sz);
void *xcalloc(size_t n, size_t sz);
void *xrealloc(void *p, size_t sz);
char *xstrdup(const char *s);
char *xstrndup(const char *s, size_t n);

void compile_error(const char *file, int line, const char *fmt, ...);
void compile_warn(const char *file, int line, const char *fmt, ...);

Token *lex_file(const char *filename, const char *src, int *out_ntoks);
CompilationUnit *parse_unit(const char *filename, Token *toks, int ntoks);

Type *make_prim_type(TypeKind k);
Type *make_class_type(const char *internal_name);
Type *make_array_type(Type *elem, int dims);
bool type_is_numeric(Type *t);
bool type_is_integral(Type *t);
bool type_is_wide(Type *t);
bool type_equals(Type *a, Type *b);
void type_to_descriptor(Type *t, char *buf, size_t sz);

bool generate_unit(CompilationUnit *cu, CompilationUnit **all_units, int nunits);

#endif
