#include "javac.h"
#include <sys/stat.h>
#include <errno.h>
#include <zlib.h>

/* --- Bytecode Buffer --- */
typedef struct {
    uint8_t *data;
    int len;
    int cap;
} Buf;

static void buf_init(Buf *b) { b->cap = 256; b->len = 0; b->data = xmalloc((size_t)b->cap); }
static void buf_u1(Buf *b, uint8_t v) {
    if (b->len + 1 > b->cap) { b->cap *= 2; b->data = xrealloc(b->data, (size_t)b->cap); }
    b->data[b->len++] = v;
}
static void buf_u2(Buf *b, uint16_t v) { buf_u1(b, (uint8_t)(v >> 8)); buf_u1(b, (uint8_t)(v & 0xFF)); }
static void buf_u4(Buf *b, uint32_t v) {
    buf_u1(b, (uint8_t)(v >> 24)); buf_u1(b, (uint8_t)((v >> 16) & 0xFF));
    buf_u1(b, (uint8_t)((v >> 8) & 0xFF)); buf_u1(b, (uint8_t)(v & 0xFF));
}
static void buf_bytes(Buf *b, const void *p, int n) {
    if (b->len + n > b->cap) {
        while (b->len + n > b->cap) b->cap *= 2;
        b->data = xrealloc(b->data, (size_t)b->cap);
    }
    memcpy(b->data + b->len, p, (size_t)n);
    b->len += n;
}
static void patch_u2(Buf *b, int pos, uint16_t v) {
    b->data[pos] = (uint8_t)(v >> 8);
    b->data[pos + 1] = (uint8_t)(v & 0xFF);
}
static void patch_i2(Buf *b, int pos, int16_t v) { patch_u2(b, pos, (uint16_t)v); }

/* --- JVM Opcodes --- */
enum {
    OP_NOP = 0x00, OP_ACONST_NULL = 0x01,
    OP_ICONST_M1 = 0x02, OP_ICONST_0 = 0x03, OP_ICONST_1 = 0x04, OP_ICONST_2 = 0x05,
    OP_ICONST_3 = 0x06, OP_ICONST_4 = 0x07, OP_ICONST_5 = 0x08,
    OP_LCONST_0 = 0x09, OP_LCONST_1 = 0x0A,
    OP_FCONST_0 = 0x0B, OP_FCONST_1 = 0x0C, OP_FCONST_2 = 0x0D,
    OP_DCONST_0 = 0x0E, OP_DCONST_1 = 0x0F,
    OP_BIPUSH = 0x10, OP_SIPUSH = 0x11, OP_LDC = 0x12, OP_LDC_W = 0x13, OP_LDC2_W = 0x14,
    OP_ILOAD = 0x15, OP_LLOAD = 0x16, OP_FLOAD = 0x17, OP_DLOAD = 0x18, OP_ALOAD = 0x19,
    OP_ALOAD_0 = 0x2A,
    OP_IALOAD = 0x2E, OP_LALOAD = 0x2F, OP_FALOAD = 0x30, OP_DALOAD = 0x31,
    OP_AALOAD = 0x32, OP_BALOAD = 0x33, OP_CALOAD = 0x34, OP_SALOAD = 0x35,
    OP_ISTORE = 0x36, OP_LSTORE = 0x37, OP_FSTORE = 0x38, OP_DSTORE = 0x39, OP_ASTORE = 0x3A,
    OP_IASTORE = 0x4F, OP_LASTORE = 0x50, OP_FASTORE = 0x51, OP_DASTORE = 0x52,
    OP_AASTORE = 0x53, OP_BASTORE = 0x54, OP_CASTORE = 0x55, OP_SASTORE = 0x56,
    OP_POP = 0x57, OP_POP2 = 0x58, OP_DUP = 0x59, OP_DUP_X1 = 0x5A, OP_DUP_X2 = 0x5B,
    OP_DUP2 = 0x5C, OP_DUP2_X1 = 0x5D, OP_DUP2_X2 = 0x5E, OP_SWAP = 0x5F,
    OP_IADD = 0x60, OP_LADD = 0x61, OP_FADD = 0x62, OP_DADD = 0x63,
    OP_ISUB = 0x64, OP_LSUB = 0x65, OP_FSUB = 0x66, OP_DSUB = 0x67,
    OP_IMUL = 0x68, OP_LMUL = 0x69, OP_FMUL = 0x6A, OP_DMUL = 0x6B,
    OP_IDIV = 0x6C, OP_LDIV = 0x6D, OP_FDIV = 0x6E, OP_DDIV = 0x6F,
    OP_IREM = 0x70, OP_LREM = 0x71, OP_FREM = 0x72, OP_DREM = 0x73,
    OP_INEG = 0x74, OP_LNEG = 0x75, OP_FNEG = 0x76, OP_DNEG = 0x77,
    OP_ISHL = 0x78, OP_LSHL = 0x79, OP_ISHR = 0x7A, OP_LSHR = 0x7B, OP_IUSHR = 0x7C, OP_LUSHR = 0x7D,
    OP_IAND = 0x7E, OP_LAND = 0x7F, OP_IOR = 0x80, OP_LOR = 0x81, OP_IXOR = 0x82, OP_LXOR = 0x83,
    OP_IINC = 0x84,
    OP_I2L = 0x85, OP_I2F = 0x86, OP_I2D = 0x87,
    OP_L2I = 0x88, OP_L2F = 0x89, OP_L2D = 0x8A,
    OP_F2I = 0x8B, OP_F2L = 0x8C, OP_F2D = 0x8D,
    OP_D2I = 0x8E, OP_D2L = 0x8F, OP_D2F = 0x90,
    OP_I2B = 0x91, OP_I2C = 0x92, OP_I2S = 0x93,
    OP_LCMP = 0x94, OP_FCMPL = 0x95, OP_FCMPG = 0x96, OP_DCMPL = 0x97, OP_DCMPG = 0x98,
    OP_IFEQ = 0x99, OP_IFNE = 0x9A, OP_IFLT = 0x9B, OP_IFGE = 0x9C, OP_IFGT = 0x9D, OP_IFLE = 0x9E,
    OP_IF_ICMPEQ = 0x9F, OP_IF_ICMPNE = 0xA0, OP_IF_ICMPLT = 0xA1, OP_IF_ICMPGE = 0xA2,
    OP_IF_ICMPGT = 0xA3, OP_IF_ICMPLE = 0xA4, OP_IF_ACMPEQ = 0xA5, OP_IF_ACMPNE = 0xA6,
    OP_GOTO = 0xA7,
    OP_IRETURN = 0xAC, OP_LRETURN = 0xAD, OP_FRETURN = 0xAE, OP_DRETURN = 0xAF,
    OP_ARETURN = 0xB0, OP_RETURN = 0xB1,
    OP_GETSTATIC = 0xB2, OP_PUTSTATIC = 0xB3, OP_GETFIELD = 0xB4, OP_PUTFIELD = 0xB5,
    OP_INVOKEVIRTUAL = 0xB6, OP_INVOKESPECIAL = 0xB7, OP_INVOKESTATIC = 0xB8, OP_INVOKEINTERFACE = 0xB9,
    OP_NEW = 0xBB, OP_NEWARRAY = 0xBC, OP_ANEWARRAY = 0xBD, OP_ARRAYLENGTH = 0xBE,
    OP_ATHROW = 0xBF, OP_CHECKCAST = 0xC0, OP_INSTANCEOF = 0xC1,
    OP_MONITORENTER = 0xC2, OP_MONITOREXIT = 0xC3,
    OP_IFNULL = 0xC6, OP_IFNONNULL = 0xC7
};

/* --- Constant Pool --- */
typedef enum {
    CP_UTF8 = 1, CP_INT = 3, CP_FLOAT = 4, CP_LONG = 5, CP_DOUBLE = 6,
    CP_CLASS = 7, CP_STRING = 8, CP_FIELDREF = 9, CP_METHODREF = 10,
    CP_IFACE_METHODREF = 11, CP_NAME_AND_TYPE = 12
} CpTag;

typedef struct {
    CpTag tag;
    char *sval;
    int64_t ival;
    uint16_t idx1, idx2;
} CpEntry;

typedef struct {
    CpEntry *entries;
    int count;
    int cap;
} ConstPool;

static void cp_init(ConstPool *cp) {
    cp->cap = 256; cp->count = 1;
    cp->entries = xcalloc((size_t)cp->cap, sizeof(CpEntry));
}
static void cp_grow(ConstPool *cp, int need) {
    while (cp->count + need >= cp->cap) {
        cp->cap *= 2;
        cp->entries = xrealloc(cp->entries, (size_t)cp->cap * sizeof(CpEntry));
    }
}
static uint16_t cp_utf8(ConstPool *cp, const char *s) {
    for (int i = 1; i < cp->count; i++) {
        if (cp->entries[i].tag == CP_UTF8 && strcmp(cp->entries[i].sval, s) == 0)
            return (uint16_t)i;
    }
    cp_grow(cp, 1);
    int id = cp->count++;
    cp->entries[id].tag = CP_UTF8;
    cp->entries[id].sval = xstrdup(s);
    return (uint16_t)id;
}
static uint16_t cp_int(ConstPool *cp, int32_t v) {
    for (int i = 1; i < cp->count; i++) {
        if (cp->entries[i].tag == CP_INT && (int32_t)cp->entries[i].ival == v)
            return (uint16_t)i;
    }
    cp_grow(cp, 1);
    int id = cp->count++;
    cp->entries[id].tag = CP_INT;
    cp->entries[id].ival = v;
    return (uint16_t)id;
}
static uint16_t cp_float(ConstPool *cp, float v) {
    uint32_t bits; memcpy(&bits, &v, 4);
    for (int i = 1; i < cp->count; i++) {
        if (cp->entries[i].tag == CP_FLOAT && (uint32_t)cp->entries[i].ival == bits)
            return (uint16_t)i;
    }
    cp_grow(cp, 1);
    int id = cp->count++;
    cp->entries[id].tag = CP_FLOAT;
    cp->entries[id].ival = (int64_t)bits;
    return (uint16_t)id;
}
static uint16_t cp_long(ConstPool *cp, int64_t v) {
    for (int i = 1; i < cp->count; i++) {
        if (cp->entries[i].tag == CP_LONG && cp->entries[i].ival == v)
            return (uint16_t)i;
    }
    cp_grow(cp, 2);
    int id = cp->count;
    cp->entries[id].tag = CP_LONG;
    cp->entries[id].ival = v;
    cp->count += 2;
    cp->entries[id + 1].tag = 0;
    return (uint16_t)id;
}
static uint16_t cp_double(ConstPool *cp, double v) {
    uint64_t bits; memcpy(&bits, &v, 8);
    for (int i = 1; i < cp->count; i++) {
        if (cp->entries[i].tag == CP_DOUBLE && (uint64_t)cp->entries[i].ival == bits)
            return (uint16_t)i;
    }
    cp_grow(cp, 2);
    int id = cp->count;
    cp->entries[id].tag = CP_DOUBLE;
    cp->entries[id].ival = (int64_t)bits;
    cp->count += 2;
    cp->entries[id + 1].tag = 0;
    return (uint16_t)id;
}
static uint16_t cp_class(ConstPool *cp, const char *name) {
    uint16_t u = cp_utf8(cp, name);
    for (int i = 1; i < cp->count; i++) {
        if (cp->entries[i].tag == CP_CLASS && cp->entries[i].idx1 == u)
            return (uint16_t)i;
    }
    cp_grow(cp, 1);
    int id = cp->count++;
    cp->entries[id].tag = CP_CLASS;
    cp->entries[id].idx1 = u;
    return (uint16_t)id;
}
static uint16_t cp_string(ConstPool *cp, const char *s) {
    uint16_t u = cp_utf8(cp, s);
    for (int i = 1; i < cp->count; i++) {
        if (cp->entries[i].tag == CP_STRING && cp->entries[i].idx1 == u)
            return (uint16_t)i;
    }
    cp_grow(cp, 1);
    int id = cp->count++;
    cp->entries[id].tag = CP_STRING;
    cp->entries[id].idx1 = u;
    return (uint16_t)id;
}
static uint16_t cp_nat(ConstPool *cp, const char *name, const char *desc) {
    uint16_t n = cp_utf8(cp, name);
    uint16_t d = cp_utf8(cp, desc);
    for (int i = 1; i < cp->count; i++) {
        if (cp->entries[i].tag == CP_NAME_AND_TYPE && cp->entries[i].idx1 == n && cp->entries[i].idx2 == d)
            return (uint16_t)i;
    }
    cp_grow(cp, 1);
    int id = cp->count++;
    cp->entries[id].tag = CP_NAME_AND_TYPE;
    cp->entries[id].idx1 = n; cp->entries[id].idx2 = d;
    return (uint16_t)id;
}
static uint16_t cp_ref(ConstPool *cp, CpTag tag, const char *cls, const char *name, const char *desc) {
    uint16_t c = cp_class(cp, cls);
    uint16_t nat = cp_nat(cp, name, desc);
    for (int i = 1; i < cp->count; i++) {
        if (cp->entries[i].tag == tag && cp->entries[i].idx1 == c && cp->entries[i].idx2 == nat)
            return (uint16_t)i;
    }
    cp_grow(cp, 1);
    int id = cp->count++;
    cp->entries[id].tag = tag;
    cp->entries[id].idx1 = c; cp->entries[id].idx2 = nat;
    return (uint16_t)id;
}

static void cp_write(ConstPool *cp, Buf *out) {
    buf_u2(out, (uint16_t)cp->count);
    for (int i = 1; i < cp->count; i++) {
        CpEntry *e = &cp->entries[i];
        buf_u1(out, (uint8_t)e->tag);
        switch (e->tag) {
            case CP_UTF8: {
                uint16_t len = (uint16_t)strlen(e->sval);
                buf_u2(out, len);
                buf_bytes(out, e->sval, len);
                break;
            }
            case CP_INT:
            case CP_FLOAT:
                buf_u4(out, (uint32_t)e->ival);
                break;
            case CP_LONG:
            case CP_DOUBLE:
                buf_u4(out, (uint32_t)((uint64_t)e->ival >> 32));
                buf_u4(out, (uint32_t)((uint64_t)e->ival & 0xFFFFFFFFULL));
                i++;
                break;
            case CP_CLASS:
            case CP_STRING:
                buf_u2(out, e->idx1);
                break;
            case CP_FIELDREF:
            case CP_METHODREF:
            case CP_IFACE_METHODREF:
            case CP_NAME_AND_TYPE:
                buf_u2(out, e->idx1);
                buf_u2(out, e->idx2);
                break;
        }
    }
}

/* --- Known JDK Signatures --- */
typedef struct {
    const char *cls;
    const char *name;
    const char *desc;
    bool is_static;
    bool is_iface;
} JdkMethod;

static const JdkMethod JDK_METHODS[] = {
    /* PrintStream */
    {"java/io/PrintStream", "println", "()V", false, false},
    {"java/io/PrintStream", "println", "(Ljava/lang/String;)V", false, false},
    {"java/io/PrintStream", "println", "(I)V", false, false},
    {"java/io/PrintStream", "println", "(J)V", false, false},
    {"java/io/PrintStream", "println", "(F)V", false, false},
    {"java/io/PrintStream", "println", "(D)V", false, false},
    {"java/io/PrintStream", "println", "(Z)V", false, false},
    {"java/io/PrintStream", "println", "(C)V", false, false},
    {"java/io/PrintStream", "println", "(Ljava/lang/Object;)V", false, false},
    {"java/io/PrintStream", "print", "(Ljava/lang/String;)V", false, false},
    {"java/io/PrintStream", "print", "(I)V", false, false},
    {"java/io/PrintStream", "print", "(J)V", false, false},
    {"java/io/PrintStream", "print", "(F)V", false, false},
    {"java/io/PrintStream", "print", "(D)V", false, false},
    {"java/io/PrintStream", "print", "(Z)V", false, false},
    {"java/io/PrintStream", "print", "(C)V", false, false},
    {"java/io/PrintStream", "print", "(Ljava/lang/Object;)V", false, false},
    /* String */
    {"java/lang/String", "length", "()I", false, false},
    {"java/lang/String", "charAt", "(I)C", false, false},
    {"java/lang/String", "equals", "(Ljava/lang/Object;)Z", false, false},
    {"java/lang/String", "equalsIgnoreCase", "(Ljava/lang/String;)Z", false, false},
    {"java/lang/String", "compareTo", "(Ljava/lang/String;)I", false, false},
    {"java/lang/String", "substring", "(I)Ljava/lang/String;", false, false},
    {"java/lang/String", "substring", "(II)Ljava/lang/String;", false, false},
    {"java/lang/String", "indexOf", "(Ljava/lang/String;)I", false, false},
    {"java/lang/String", "indexOf", "(I)I", false, false},
    {"java/lang/String", "contains", "(Ljava/lang/CharSequence;)Z", false, false},
    {"java/lang/String", "startsWith", "(Ljava/lang/String;)Z", false, false},
    {"java/lang/String", "endsWith", "(Ljava/lang/String;)Z", false, false},
    {"java/lang/String", "toLowerCase", "()Ljava/lang/String;", false, false},
    {"java/lang/String", "toUpperCase", "()Ljava/lang/String;", false, false},
    {"java/lang/String", "trim", "()Ljava/lang/String;", false, false},
    {"java/lang/String", "strip", "()Ljava/lang/String;", false, false},
    {"java/lang/String", "isBlank", "()Z", false, false},
    {"java/lang/String", "repeat", "(I)Ljava/lang/String;", false, false},
    {"java/lang/String", "replace", "(CC)Ljava/lang/String;", false, false},
    {"java/lang/String", "replace", "(Ljava/lang/CharSequence;Ljava/lang/CharSequence;)Ljava/lang/String;", false, false},
    {"java/lang/String", "split", "(Ljava/lang/String;)[Ljava/lang/String;", false, false},
    {"java/lang/String", "toCharArray", "()[C", false, false},
    {"java/lang/String", "isEmpty", "()Z", false, false},
    {"java/lang/String", "valueOf", "(I)Ljava/lang/String;", true, false},
    {"java/lang/String", "valueOf", "(J)Ljava/lang/String;", true, false},
    {"java/lang/String", "valueOf", "(D)Ljava/lang/String;", true, false},
    {"java/lang/String", "valueOf", "(Z)Ljava/lang/String;", true, false},
    {"java/lang/String", "valueOf", "(C)Ljava/lang/String;", true, false},
    {"java/lang/String", "valueOf", "(Ljava/lang/Object;)Ljava/lang/String;", true, false},
    /* Math */
    {"java/lang/Math", "abs", "(I)I", true, false},
    {"java/lang/Math", "abs", "(J)J", true, false},
    {"java/lang/Math", "abs", "(D)D", true, false},
    {"java/lang/Math", "max", "(II)I", true, false},
    {"java/lang/Math", "max", "(JJ)J", true, false},
    {"java/lang/Math", "max", "(DD)D", true, false},
    {"java/lang/Math", "min", "(II)I", true, false},
    {"java/lang/Math", "min", "(JJ)J", true, false},
    {"java/lang/Math", "min", "(DD)D", true, false},
    {"java/lang/Math", "sqrt", "(D)D", true, false},
    {"java/lang/Math", "pow", "(DD)D", true, false},
    {"java/lang/Math", "sin", "(D)D", true, false},
    {"java/lang/Math", "cos", "(D)D", true, false},
    {"java/lang/Math", "tan", "(D)D", true, false},
    {"java/lang/Math", "floor", "(D)D", true, false},
    {"java/lang/Math", "ceil", "(D)D", true, false},
    {"java/lang/Math", "round", "(D)J", true, false},
    {"java/lang/Math", "random", "()D", true, false},
    /* Integer / Long / Double / Float / Boolean / Character */
    {"java/lang/Integer", "parseInt", "(Ljava/lang/String;)I", true, false},
    {"java/lang/Integer", "toString", "(I)Ljava/lang/String;", true, false},
    {"java/lang/Integer", "valueOf", "(I)Ljava/lang/Integer;", true, false},
    {"java/lang/Integer", "intValue", "()I", false, false},
    {"java/lang/Long", "parseLong", "(Ljava/lang/String;)J", true, false},
    {"java/lang/Long", "toString", "(J)Ljava/lang/String;", true, false},
    {"java/lang/Long", "valueOf", "(J)Ljava/lang/Long;", true, false},
    {"java/lang/Long", "longValue", "()J", false, false},
    {"java/lang/Double", "parseDouble", "(Ljava/lang/String;)D", true, false},
    {"java/lang/Double", "toString", "(D)Ljava/lang/String;", true, false},
    {"java/lang/Double", "valueOf", "(D)Ljava/lang/Double;", true, false},
    {"java/lang/Double", "doubleValue", "()D", false, false},
    {"java/lang/Float", "valueOf", "(F)Ljava/lang/Float;", true, false},
    {"java/lang/Float", "floatValue", "()F", false, false},
    {"java/lang/Boolean", "parseBoolean", "(Ljava/lang/String;)Z", true, false},
    {"java/lang/Boolean", "valueOf", "(Z)Ljava/lang/Boolean;", true, false},
    {"java/lang/Boolean", "booleanValue", "()Z", false, false},
    {"java/lang/Character", "isDigit", "(C)Z", true, false},
    {"java/lang/Character", "isLetter", "(C)Z", true, false},
    {"java/lang/Character", "toUpperCase", "(C)C", true, false},
    {"java/lang/Character", "toLowerCase", "(C)C", true, false},
    {"java/lang/Character", "valueOf", "(C)Ljava/lang/Character;", true, false},
    {"java/lang/Character", "charValue", "()C", false, false},
    /* System & Object & Exceptions */
    {"java/lang/System", "currentTimeMillis", "()J", true, false},
    {"java/lang/System", "nanoTime", "()J", true, false},
    {"java/lang/System", "exit", "(I)V", true, false},
    {"java/lang/Object", "toString", "()Ljava/lang/String;", false, false},
    {"java/lang/Object", "equals", "(Ljava/lang/Object;)Z", false, false},
    {"java/lang/Object", "hashCode", "()I", false, false},
    {"java/lang/Throwable", "getMessage", "()Ljava/lang/String;", false, false},
    {"java/lang/Throwable", "printStackTrace", "()V", false, false},
    /* StringBuilder */
    {"java/lang/StringBuilder", "append", "(Ljava/lang/String;)Ljava/lang/StringBuilder;", false, false},
    {"java/lang/StringBuilder", "append", "(I)Ljava/lang/StringBuilder;", false, false},
    {"java/lang/StringBuilder", "append", "(J)Ljava/lang/StringBuilder;", false, false},
    {"java/lang/StringBuilder", "append", "(D)Ljava/lang/StringBuilder;", false, false},
    {"java/lang/StringBuilder", "append", "(C)Ljava/lang/StringBuilder;", false, false},
    {"java/lang/StringBuilder", "append", "(Z)Ljava/lang/StringBuilder;", false, false},
    {"java/lang/StringBuilder", "append", "(Ljava/lang/Object;)Ljava/lang/StringBuilder;", false, false},
    {"java/lang/StringBuilder", "toString", "()Ljava/lang/String;", false, false},
    /* Collections & Interfaces */
    {"java/util/List", "of", "()Ljava/util/List;", true, true},
    {"java/util/List", "of", "(Ljava/lang/Object;)Ljava/util/List;", true, true},
    {"java/util/List", "of", "(Ljava/lang/Object;Ljava/lang/Object;)Ljava/util/List;", true, true},
    {"java/util/List", "of", "(Ljava/lang/Object;Ljava/lang/Object;Ljava/lang/Object;)Ljava/util/List;", true, true},
    {"java/util/List", "add", "(Ljava/lang/Object;)Z", false, true},
    {"java/util/List", "get", "(I)Ljava/lang/Object;", false, true},
    {"java/util/List", "set", "(ILjava/lang/Object;)Ljava/lang/Object;", false, true},
    {"java/util/List", "size", "()I", false, true},
    {"java/util/List", "isEmpty", "()Z", false, true},
    {"java/util/List", "contains", "(Ljava/lang/Object;)Z", false, true},
    {"java/util/List", "clear", "()V", false, true},
    {"java/util/List", "iterator", "()Ljava/util/Iterator;", false, true},
    {"java/util/ArrayList", "add", "(Ljava/lang/Object;)Z", false, false},
    {"java/util/ArrayList", "get", "(I)Ljava/lang/Object;", false, false},
    {"java/util/ArrayList", "set", "(ILjava/lang/Object;)Ljava/lang/Object;", false, false},
    {"java/util/ArrayList", "size", "()I", false, false},
    {"java/util/ArrayList", "isEmpty", "()Z", false, false},
    {"java/util/ArrayList", "contains", "(Ljava/lang/Object;)Z", false, false},
    {"java/util/ArrayList", "clear", "()V", false, false},
    {"java/util/ArrayList", "iterator", "()Ljava/util/Iterator;", false, false},
    {"java/util/Map", "put", "(Ljava/lang/Object;Ljava/lang/Object;)Ljava/lang/Object;", false, true},
    {"java/util/Map", "get", "(Ljava/lang/Object;)Ljava/lang/Object;", false, true},
    {"java/util/Map", "containsKey", "(Ljava/lang/Object;)Z", false, true},
    {"java/util/Map", "size", "()I", false, true},
    {"java/util/HashMap", "put", "(Ljava/lang/Object;Ljava/lang/Object;)Ljava/lang/Object;", false, false},
    {"java/util/HashMap", "get", "(Ljava/lang/Object;)Ljava/lang/Object;", false, false},
    {"java/util/HashMap", "containsKey", "(Ljava/lang/Object;)Z", false, false},
    {"java/util/HashMap", "size", "()I", false, false},
    {"java/util/Set", "add", "(Ljava/lang/Object;)Z", false, true},
    {"java/util/Set", "contains", "(Ljava/lang/Object;)Z", false, true},
    {"java/util/Set", "size", "()I", false, true},
    {"java/util/HashSet", "add", "(Ljava/lang/Object;)Z", false, false},
    {"java/util/HashSet", "contains", "(Ljava/lang/Object;)Z", false, false},
    {"java/util/HashSet", "size", "()I", false, false},
    {"java/util/Iterator", "hasNext", "()Z", false, true},
    {"java/util/Iterator", "next", "()Ljava/lang/Object;", false, true},
    {"java/util/Optional", "of", "(Ljava/lang/Object;)Ljava/util/Optional;", true, false},
    {"java/util/Optional", "empty", "()Ljava/util/Optional;", true, false},
    {"java/util/Optional", "isPresent", "()Z", false, false},
    {"java/util/Optional", "get", "()Ljava/lang/Object;", false, false},
    {"java/util/Optional", "orElse", "(Ljava/lang/Object;)Ljava/lang/Object;", false, false},
    {"java/util/Arrays", "sort", "([I)V", true, false},
    {"java/util/Arrays", "sort", "([Ljava/lang/Object;)V", true, false},
    {"java/util/Arrays", "toString", "([I)Ljava/lang/String;", true, false},
    {"java/util/Arrays", "toString", "([Ljava/lang/Object;)Ljava/lang/String;", true, false},
    {"java/util/Scanner", "nextLine", "()Ljava/lang/String;", false, false},
    {"java/util/Scanner", "next", "()Ljava/lang/String;", false, false},
    {"java/util/Scanner", "nextInt", "()I", false, false},
    {"java/util/Scanner", "nextDouble", "()D", false, false},
    {"java/util/Scanner", "hasNext", "()Z", false, false},
    {"java/util/Scanner", "hasNextInt", "()Z", false, false},
    {"java/util/Scanner", "close", "()V", false, false},
    {"java/util/Objects", "equals", "(Ljava/lang/Object;Ljava/lang/Object;)Z", true, false},
    {"java/util/Objects", "requireNonNull", "(Ljava/lang/Object;)Ljava/lang/Object;", true, false},
    {"java/util/Random", "nextInt", "(I)I", false, false},
    {"java/util/Random", "nextDouble", "()D", false, false},
    {"java/lang/AutoCloseable", "close", "()V", false, true},
    {"java/util/Collections", "sort", "(Ljava/util/List;Ljava/util/Comparator;)V", true, false},
    {"java/util/Arrays", "sort", "([Ljava/lang/Object;Ljava/util/Comparator;)V", true, false},
    {"java/util/List", "forEach", "(Ljava/util/function/Consumer;)V", false, true},
    {"java/util/ArrayList", "forEach", "(Ljava/util/function/Consumer;)V", false, false},
    {"java/lang/Runnable", "run", "()V", false, true},
    {"java/util/concurrent/Callable", "call", "()Ljava/lang/Object;", false, true},
    {"java/util/Comparator", "compare", "(Ljava/lang/Object;Ljava/lang/Object;)I", false, true},
    {"java/util/function/Function", "apply", "(Ljava/lang/Object;)Ljava/lang/Object;", false, true},
    {"java/util/function/UnaryOperator", "apply", "(Ljava/lang/Object;)Ljava/lang/Object;", false, true},
    {"java/util/function/BiFunction", "apply", "(Ljava/lang/Object;Ljava/lang/Object;)Ljava/lang/Object;", false, true},
    {"java/util/function/BinaryOperator", "apply", "(Ljava/lang/Object;Ljava/lang/Object;)Ljava/lang/Object;", false, true},
    {"java/util/function/Predicate", "test", "(Ljava/lang/Object;)Z", false, true},
    {"java/util/function/BiPredicate", "test", "(Ljava/lang/Object;Ljava/lang/Object;)Z", false, true},
    {"java/util/function/Consumer", "accept", "(Ljava/lang/Object;)V", false, true},
    {"java/util/function/BiConsumer", "accept", "(Ljava/lang/Object;Ljava/lang/Object;)V", false, true},
    {"java/util/function/Supplier", "get", "()Ljava/lang/Object;", false, true},
    {"java/util/function/IntUnaryOperator", "applyAsInt", "(I)I", false, true},
    {"java/util/function/IntBinaryOperator", "applyAsInt", "(II)I", false, true},
    {"java/util/function/IntPredicate", "test", "(I)Z", false, true},
    {"java/util/function/IntConsumer", "accept", "(I)V", false, true},
    {"java/util/function/IntSupplier", "getAsInt", "()I", false, true},
    {"java/util/function/IntFunction", "apply", "(I)Ljava/lang/Object;", false, true},
    {"java/util/function/ToIntFunction", "applyAsInt", "(Ljava/lang/Object;)I", false, true},
    {NULL, NULL, NULL, false, false}
};

/* --- External .class file metadata cache --- */
typedef struct {
    char *name;
    char *desc;
    char *signature;
    bool is_static;
    bool is_abstract;
} ExtMember;

typedef struct {
    char *internal_name;
    char *super_name;
    char *signature;
    char **ifaces; int nifaces;
    bool is_interface;
    ExtMember *fields; int nfields;
    ExtMember *methods; int nmethods;
} ExtClass;

static ExtClass *g_ext_classes[2048];
static int g_next_classes = 0;

static uint16_t rd_u2(const uint8_t *b, int *pos) {
    uint16_t v = (uint16_t)((b[*pos] << 8) | b[*pos + 1]);
    *pos += 2; return v;
}
static uint32_t rd_u4(const uint8_t *b, int *pos) {
    uint32_t v = ((uint32_t)b[*pos] << 24) | ((uint32_t)b[*pos + 1] << 16) |
                 ((uint32_t)b[*pos + 2] << 8) | b[*pos + 3];
    *pos += 4; return v;
}

/* --- .jar / .zip class lookup (e.g. android.jar) --- */
typedef struct { char *path; uint8_t *cd; uint32_t cd_size; uint32_t n; bool ok; } JarIdx;
static JarIdx g_jars[MAX_PATHS];
static int g_njars = 0;
static uint32_t jz_le16(const uint8_t *p) { return (uint32_t)p[0] | ((uint32_t)p[1] << 8); }
static uint32_t jz_le32(const uint8_t *p) { return jz_le16(p) | (jz_le16(p + 2) << 16); }

static JarIdx *jar_open(const char *path) {
    for (int i = 0; i < g_njars; i++) if (strcmp(g_jars[i].path, path) == 0) return g_jars[i].ok ? &g_jars[i] : NULL;
    if (g_njars >= MAX_PATHS) return NULL;
    JarIdx *j = &g_jars[g_njars++];
    memset(j, 0, sizeof(*j));
    j->path = xstrdup(path);
    FILE *f = fopen(path, "rb");
    if (!f) return NULL;
    fseek(f, 0, SEEK_END);
    long fsz = ftell(f);
    long tail = fsz < 65557 ? fsz : 65557;
    uint8_t *t = xmalloc((size_t)tail);
    fseek(f, fsz - tail, SEEK_SET);
    if (fread(t, 1, (size_t)tail, f) != (size_t)tail) { free(t); fclose(f); return NULL; }
    long e = -1;
    for (long i = tail - 22; i >= 0; i--) if (jz_le32(t + i) == 0x06054b50) { e = i; break; }
    if (e < 0) { free(t); fclose(f); return NULL; }
    j->n = jz_le16(t + e + 10);
    j->cd_size = jz_le32(t + e + 12);
    uint32_t cd_off = jz_le32(t + e + 16);
    free(t);
    j->cd = xmalloc(j->cd_size ? j->cd_size : 1);
    fseek(f, (long)cd_off, SEEK_SET);
    if (fread(j->cd, 1, j->cd_size, f) != j->cd_size) { fclose(f); free(j->cd); j->cd = NULL; return NULL; }
    fclose(f);
    j->ok = true;
    return j;
}

/* Returns malloc'd uncompressed bytes of <entry> inside <jar>, or NULL. */
static uint8_t *jar_read_entry(const char *jar, const char *entry, long *out_sz) {
    JarIdx *j = jar_open(jar);
    if (!j) return NULL;
    size_t elen = strlen(entry);
    uint32_t off = 0;
    for (uint32_t i = 0; i < j->n && off + 46 <= j->cd_size; i++) {
        const uint8_t *c = j->cd + off;
        if (jz_le32(c) != 0x02014b50) break;
        uint32_t method = jz_le16(c + 10), csz = jz_le32(c + 20), usz = jz_le32(c + 24);
        uint32_t nl = jz_le16(c + 28), xl = jz_le16(c + 30), cl = jz_le16(c + 32), lho = jz_le32(c + 42);
        if (nl == elen && memcmp(c + 46, entry, elen) == 0) {
            if (usz > 4u * 1024 * 1024) return NULL;
            FILE *f = fopen(jar, "rb");
            if (!f) return NULL;
            uint8_t lh[30];
            fseek(f, (long)lho, SEEK_SET);
            if (fread(lh, 1, 30, f) != 30 || jz_le32(lh) != 0x04034b50) { fclose(f); return NULL; }
            fseek(f, (long)(lho + 30 + jz_le16(lh + 26) + jz_le16(lh + 28)), SEEK_SET);
            uint8_t *comp = xmalloc(csz ? csz : 1);
            if (fread(comp, 1, csz, f) != csz) { fclose(f); free(comp); return NULL; }
            fclose(f);
            uint8_t *out = xmalloc(usz ? usz : 1);
            if (method == 0) {
                memcpy(out, comp, usz < csz ? usz : csz);
            } else if (method == 8) {
                z_stream zs; memset(&zs, 0, sizeof(zs));
                if (inflateInit2(&zs, -15) != Z_OK) { free(comp); free(out); return NULL; }
                zs.next_in = comp; zs.avail_in = csz; zs.next_out = out; zs.avail_out = usz;
                int r = inflate(&zs, Z_FINISH);
                inflateEnd(&zs);
                if (r != Z_STREAM_END) { free(comp); free(out); return NULL; }
            } else { free(comp); free(out); return NULL; }
            free(comp);
            *out_sz = (long)usz;
            return out;
        }
        off += 46 + nl + xl + cl;
    }
    return NULL;
}

static bool path_is_jar(const char *p) {
    size_t n = strlen(p);
    return (n > 4 && strcmp(p + n - 4, ".jar") == 0) || (n > 4 && strcmp(p + n - 4, ".zip") == 0);
}

static ExtClass *load_ext_class(const char *internal_name) {
    for (int i = 0; i < g_next_classes; i++) {
        if (strcmp(g_ext_classes[i]->internal_name, internal_name) == 0) return g_ext_classes[i];
    }
    const char *dirs[MAX_PATHS + 2];
    int ndirs = 0;
    if (g_opts.out_dir) dirs[ndirs++] = g_opts.out_dir;
    for (int i = 0; i < g_opts.nclasspath; i++) dirs[ndirs++] = g_opts.classpath[i];
    dirs[ndirs++] = ".";

    uint8_t *b = NULL;
    long sz = 0;
    char path[1024];
    for (int i = 0; i < ndirs && !b; i++) {
        if (path_is_jar(dirs[i])) {
            snprintf(path, sizeof(path), "%s.class", internal_name);
            b = jar_read_entry(dirs[i], path, &sz);
        } else {
            snprintf(path, sizeof(path), "%s/%s.class", dirs[i], internal_name);
            FILE *f = fopen(path, "rb");
            if (!f) continue;
            fseek(f, 0, SEEK_END);
            sz = ftell(f);
            fseek(f, 0, SEEK_SET);
            if (sz < 24 || sz > 4 * 1024 * 1024) { fclose(f); sz = 0; continue; }
            b = xmalloc((size_t)sz);
            if (fread(b, 1, (size_t)sz, f) != (size_t)sz) { free(b); b = NULL; }
            fclose(f);
        }
    }
    if (!b || sz < 24) { free(b); return NULL; }

    int pos = 0;
    if (rd_u4(b, &pos) != 0xCAFEBABE) { free(b); return NULL; }
    pos += 4; /* minor, major */
    uint16_t cp_cnt = rd_u2(b, &pos);
    char **utf8 = xcalloc(cp_cnt, sizeof(char *));
    uint16_t *cls_idx = xcalloc(cp_cnt, sizeof(uint16_t));
    for (int i = 1; i < cp_cnt && pos < sz; i++) {
        uint8_t tag = b[pos++];
        if (tag == 1) {
            uint16_t l = rd_u2(b, &pos);
            utf8[i] = xstrndup((const char *)(b + pos), l);
            pos += l;
        } else if (tag == 7) {
            cls_idx[i] = rd_u2(b, &pos);
        } else if (tag == 8 || tag == 16 || tag == 19 || tag == 20) {
            pos += 2;
        } else if (tag == 3 || tag == 4 || tag == 9 || tag == 10 || tag == 11 || tag == 12 || tag == 17 || tag == 18) {
            pos += 4;
        } else if (tag == 5 || tag == 6) {
            pos += 8; i++;
        } else if (tag == 15) {
            pos += 3;
        }
    }
    uint16_t cflags = rd_u2(b, &pos);
    rd_u2(b, &pos); /* this */
    uint16_t sup = rd_u2(b, &pos);
    uint16_t ifc = rd_u2(b, &pos);
    uint16_t if_idx[64]; int nif_kept = 0;
    for (int i = 0; i < ifc; i++) { uint16_t v = rd_u2(b, &pos); if (nif_kept < 64) if_idx[nif_kept++] = v; }

    ExtClass *ec = xcalloc(1, sizeof(ExtClass));
    ec->ifaces = xcalloc((size_t)(nif_kept ? nif_kept : 1), sizeof(char *));
    for (int i = 0; i < nif_kept; i++)
        if (if_idx[i] < cp_cnt && cls_idx[if_idx[i]] < cp_cnt && utf8[cls_idx[if_idx[i]]])
            ec->ifaces[ec->nifaces++] = xstrdup(utf8[cls_idx[if_idx[i]]]);
    ec->internal_name = xstrdup(internal_name);
    ec->super_name = (sup < cp_cnt && cls_idx[sup] < cp_cnt && utf8[cls_idx[sup]])
                     ? xstrdup(utf8[cls_idx[sup]]) : xstrdup("java/lang/Object");
    ec->is_interface = (cflags & 0x0200) != 0;

    uint16_t fc = rd_u2(b, &pos);
    ec->fields = xcalloc(fc ? fc : 1, sizeof(ExtMember));
    ec->nfields = fc;
    for (int i = 0; i < fc && pos < sz; i++) {
        uint16_t ff = rd_u2(b, &pos);
        uint16_t fn = rd_u2(b, &pos);
        uint16_t fd = rd_u2(b, &pos);
        ec->fields[i].name = xstrdup(utf8[fn] ? utf8[fn] : "");
        ec->fields[i].desc = xstrdup(utf8[fd] ? utf8[fd] : "I");
        ec->fields[i].is_static = (ff & 0x0008) != 0;
        uint16_t ac = rd_u2(b, &pos);
        for (int a = 0; a < ac; a++) { pos += 2; uint32_t al = rd_u4(b, &pos); pos += (int)al; }
    }

    uint16_t mc = rd_u2(b, &pos);
    ec->methods = xcalloc(mc ? mc : 1, sizeof(ExtMember));
    ec->nmethods = mc;
    for (int i = 0; i < mc && pos < sz; i++) {
        uint16_t mf = rd_u2(b, &pos);
        uint16_t mn = rd_u2(b, &pos);
        uint16_t md = rd_u2(b, &pos);
        ec->methods[i].name = xstrdup(utf8[mn] ? utf8[mn] : "");
        ec->methods[i].desc = xstrdup(utf8[md] ? utf8[md] : "()V");
        ec->methods[i].is_static = (mf & 0x0008) != 0;
        ec->methods[i].is_abstract = (mf & 0x0400) != 0;
        uint16_t ac = rd_u2(b, &pos);
        for (int a = 0; a < ac; a++) {
            uint16_t an = rd_u2(b, &pos);
            uint32_t al = rd_u4(b, &pos);
            if (an < cp_cnt && utf8[an] && strcmp(utf8[an], "Signature") == 0 && al == 2 && pos + 2 <= sz) {
                uint16_t si = rd_u2(b, &pos);
                if (si < cp_cnt && utf8[si]) ec->methods[i].signature = xstrdup(utf8[si]);
            } else {
                pos += (int)al;
            }
        }
    }
    if (pos + 2 <= sz) {
        uint16_t cac = rd_u2(b, &pos);
        for (int a = 0; a < cac && pos + 6 <= sz; a++) {
            uint16_t an = rd_u2(b, &pos);
            uint32_t al = rd_u4(b, &pos);
            if (an < cp_cnt && utf8[an] && strcmp(utf8[an], "Signature") == 0 && al == 2 && pos + 2 <= sz) {
                uint16_t si = rd_u2(b, &pos);
                if (si < cp_cnt && utf8[si]) ec->signature = xstrdup(utf8[si]);
            } else {
                pos += (int)al;
            }
        }
    }

    for (int i = 0; i < cp_cnt; i++) free(utf8[i]);
    free(utf8); free(cls_idx); free(b);
    if (g_next_classes < 2048) g_ext_classes[g_next_classes++] = ec;
    return ec;
}

/* --- Compiler Context --- */
typedef struct {
    char *name;
    Type *ty;
    int slot;
    int scope_depth;
} LocalVar;

typedef struct {
    int *break_patches;
    int nbreak;
    int *cont_patches;
    int ncont;
    bool allow_continue;
} LoopCtx;

typedef struct {
    uint16_t start_pc;
    uint16_t end_pc;
    uint16_t handler_pc;
    uint16_t catch_type;
} ExcEntry;

typedef struct {
    uint16_t start_pc;
    uint16_t line;
} LineEntry;

typedef struct {
    CompilationUnit *cu;
    CompilationUnit **all_units;
    int nunits;
    int cls_idx;
    char *internal_name;
    char *super_internal;
    ConstPool cp;

    Buf code;
    LocalVar locals[512];
    int nlocals;
    int next_slot;
    int max_locals;
    int scope_depth;
    LoopCtx loops[64];
    int nloops;
    ExcEntry excs[128];
    int nexcs;
    LineEntry lines[2048];
    int nlines;
    int last_line;
    Type *cur_ret_ty;

    /* Switch expression yield support */
    int *yield_patches;
    int nyields;
    int yield_slot;
    Type *yield_ty;
    int tmp_counter;
    int lambda_counter;
    bool cur_is_static;
} Codegen;
#define G_CLS (&g->cu->classes[g->cls_idx])

static void record_line(Codegen *g, int line) {
    if (!g_opts.debug_info || line <= 0 || line == g->last_line) return;
    if (g->nlines < 2048) {
        g->lines[g->nlines].start_pc = (uint16_t)g->code.len;
        g->lines[g->nlines].line = (uint16_t)line;
        g->nlines++;
        g->last_line = line;
    }
}

/* --- Name & Type Resolution --- */
static const char *JDK_LANG_CLASSES[] = {
    "Object", "String", "StringBuilder", "StringBuffer", "System", "Math",
    "Integer", "Long", "Double", "Float", "Boolean", "Character", "Byte", "Short",
    "Runtime", "Thread", "Throwable", "Exception", "RuntimeException",
    "NullPointerException", "IllegalArgumentException", "IndexOutOfBoundsException",
    "ArrayIndexOutOfBoundsException", "ArithmeticException", "ClassCastException",
    "NumberFormatException", "CharSequence", "Comparable", "Iterable", "AutoCloseable", "Runnable",
    "AssertionError", "Record", NULL
};

static ClassDecl *find_class_decl(Codegen *g, const char *internal_name, CompilationUnit **out_cu);

static char *resolve_class_name(Codegen *g, const char *raw) {
    if (!raw) return xstrdup("java/lang/Object");
    if (strchr(raw, '$') && strchr(raw, '/')) return xstrdup(raw);

    /* Enclosing nested class lookup: inside Outer$Mid, simple name Inner -> Outer$Mid$Inner or Outer$Inner */
    if (g->cu && g->cls_idx >= 0 && g->cls_idx < g->cu->nclasses && !strchr(raw, '/') && !strchr(raw, '.')) {
        const char *cur = G_CLS->name;
        while (cur && cur[0]) {
            char cand[512];
            snprintf(cand, sizeof(cand), "%s$%s", cur, raw);
            for (int c = 0; c < g->cu->nclasses; c++) {
                if (strcmp(g->cu->classes[c].name, cand) == 0) {
                    if (g->cu->package_name && g->cu->package_name[0]) {
                        char full[512];
                        snprintf(full, sizeof(full), "%s/%s", g->cu->package_name, cand);
                        for (char *p = full; *p; p++) if (*p == '.') *p = '/';
                        return xstrdup(full);
                    }
                    return xstrdup(cand);
                }
            }
            const char *dol = strrchr(cur, '$');
            if (!dol) break;
            cur = xstrndup(cur, (size_t)(dol - cur));
        }
    }

    {   /* Outer.Inner / Outer/Inner (the parser turns dots into '/'): AdapterView.OnItemClickListener -> Outer$Inner */
        const char *sep = NULL;
        if (raw[0] >= 'A' && raw[0] <= 'Z')
            for (const char *q = raw; *q; q++) if (*q == '.' || *q == '/') { sep = q; break; }
        if (sep) {
            char *head = xstrndup(raw, (size_t)(sep - raw));
            char *outer = resolve_class_name(g, head);
            char buf[768];
            size_t ol = strlen(outer);
            snprintf(buf, sizeof(buf), "%s$%s", outer, sep + 1);
            for (char *q = buf + ol + 1; *q; q++) if (*q == '.' || *q == '/') *q = '$';
            free(head); free(outer);
            return xstrdup(buf);
        }
    }
    if (strchr(raw, '/')) {
        /* Also handle pkg/Outer/Inner where pkg starts lowercase */
        if (find_class_decl(g, raw, NULL) || load_ext_class(raw)) return xstrdup(raw);
        char alt[768]; snprintf(alt, sizeof(alt), "%s", raw);
        for (int k = 0; k < 4; k++) {
            char *sl = strrchr(alt, '/');
            if (!sl) break;
            *sl = '$';
            if (find_class_decl(g, alt, NULL) || load_ext_class(alt)) return xstrdup(alt);
        }
        return xstrdup(raw);
    }

    for (int u = 0; u < g->nunits; u++) {
        CompilationUnit *cu = g->all_units[u];
        for (int c = 0; c < cu->nclasses; c++) {
            if (strcmp(cu->classes[c].name, raw) == 0) {
                bool same_pkg = (!cu->package_name && !g->cu->package_name) ||
                                (cu->package_name && g->cu->package_name &&
                                 strcmp(cu->package_name, g->cu->package_name) == 0);
                bool imported = false;
                for (int i = 0; i < g->cu->nimports; i++) {
                    const char *imp = g->cu->imports[i];
                    const char *dot = strrchr(imp, '.');
                    if (dot && strcmp(dot + 1, raw) == 0) imported = true;
                    if (dot && strcmp(dot + 1, "*") == 0 && cu->package_name) {
                        size_t plen = (size_t)(dot - imp);
                        if (strlen(cu->package_name) == plen && strncmp(cu->package_name, imp, plen) == 0)
                            imported = true;
                    }
                }
                if (same_pkg || imported || cu == g->cu) {
                    if (cu->package_name && cu->package_name[0]) {
                        char buf[512];
                        snprintf(buf, sizeof(buf), "%s/%s", cu->package_name, raw);
                        for (char *p = buf; *p; p++) if (*p == '.') *p = '/';
                        return xstrdup(buf);
                    }
                    return xstrdup(raw);
                }
            }
        }
    }

    for (int i = 0; i < g->cu->nimports; i++) {
        const char *imp = g->cu->imports[i];
        const char *dot = strrchr(imp, '.');
        if (dot && strcmp(dot + 1, raw) == 0) {
            char *res = xstrdup(imp);
            for (char *p = res; *p; p++) if (*p == '.') *p = '/';
            return res;
        }
    }

    for (int i = 0; JDK_LANG_CLASSES[i]; i++) {
        if (strcmp(JDK_LANG_CLASSES[i], raw) == 0) {
            char buf[256];
            snprintf(buf, sizeof(buf), "java/lang/%s", raw);
            return xstrdup(buf);
        }
    }

    /* Wildcard imports (android.widget.*) and java.lang.*: resolve by probing the classpath (android.jar). */
    for (int i = 0; i < g->cu->nimports; i++) {
        const char *imp = g->cu->imports[i];
        size_t il = strlen(imp);
        if (il > 2 && strcmp(imp + il - 2, ".*") == 0) {
            char buf[512];
            snprintf(buf, sizeof(buf), "%.*s/%s", (int)(il - 2), imp, raw);
            for (char *q = buf; *q; q++) if (*q == '.') *q = '/';
            if (load_ext_class(buf)) return xstrdup(buf);
        }
    }
    {
        char buf[256];
        snprintf(buf, sizeof(buf), "java/lang/%s", raw);
        if (load_ext_class(buf)) return xstrdup(buf);
    }

    {
        static const char *JUF[] = {
            "Function", "BiFunction", "Predicate", "BiPredicate",
            "Consumer", "BiConsumer", "Supplier", "UnaryOperator", "BinaryOperator",
            "IntUnaryOperator", "IntBinaryOperator", "IntPredicate", "IntConsumer",
            "IntSupplier", "IntFunction", "ToIntFunction", "LongUnaryOperator", "DoubleUnaryOperator", NULL
        };
        for (int i = 0; i < g->cu->nimports; i++) {
            if (strcmp(g->cu->imports[i], "java.util.function.*") == 0) {
                for (int j = 0; JUF[j]; j++) {
                    if (strcmp(raw, JUF[j]) == 0) {
                        char buf[256]; snprintf(buf, sizeof(buf), "java/util/function/%s", raw);
                        return xstrdup(buf);
                    }
                }
            }
            if (strcmp(g->cu->imports[i], "java.util.concurrent.*") == 0 && strcmp(raw, "Callable") == 0) {
                return xstrdup("java/util/concurrent/Callable");
            }
        }
    }
    for (int i = 0; i < g->cu->nimports; i++) {
        const char *imp = g->cu->imports[i];
        if (strcmp(imp, "java.util.*") == 0 || strcmp(imp, "java.io.*") == 0) {
            char buf[256];
            size_t plen = strlen(imp) - 2;
            snprintf(buf, sizeof(buf), "%.*s/%s", (int)plen, imp, raw);
            for (char *p = buf; *p; p++) if (*p == '.') *p = '/';
            return xstrdup(buf);
        }
    }

    if (g->cu->package_name && g->cu->package_name[0]) {
        char buf[512];
        snprintf(buf, sizeof(buf), "%s/%s", g->cu->package_name, raw);
        for (char *p = buf; *p; p++) if (*p == '.') *p = '/';
        return xstrdup(buf);
    }
    return xstrdup(raw);
}

static Type *resolve_type(Codegen *g, Type *t) {
    if (!t) return make_prim_type(TY_VOID);
    if (t->kind == TY_CLASS) {
        Type *r = make_class_type(resolve_class_name(g, t->name));
        if (t->ntype_args > 0) {
            r->ntype_args = t->ntype_args;
            r->type_args = xmalloc((size_t)t->ntype_args * sizeof(Type *));
            for (int i = 0; i < t->ntype_args; i++) r->type_args[i] = resolve_type(g, t->type_args[i]);
        }
        return r;
    }
    if (t->kind == TY_ARRAY) return make_array_type(resolve_type(g, t->elem), t->dims);
    return t;
}

static Type *parse_desc_type(const char **pp) {
    const char *p = *pp;
    char c = *p++;
    Type *res = NULL;
    switch (c) {
        case 'V': res = make_prim_type(TY_VOID); break;
        case 'Z': res = make_prim_type(TY_BOOLEAN); break;
        case 'B': res = make_prim_type(TY_BYTE); break;
        case 'S': res = make_prim_type(TY_SHORT); break;
        case 'C': res = make_prim_type(TY_CHAR); break;
        case 'I': res = make_prim_type(TY_INT); break;
        case 'J': res = make_prim_type(TY_LONG); break;
        case 'F': res = make_prim_type(TY_FLOAT); break;
        case 'D': res = make_prim_type(TY_DOUBLE); break;
        case 'L': {
            const char *semi = strchr(p, ';');
            size_t len = semi ? (size_t)(semi - p) : strlen(p);
            char *name = xstrndup(p, len);
            p = semi ? semi + 1 : p + len;
            res = make_class_type(name);
            free(name);
            break;
        }
        case '[': {
            int dims = 1;
            while (*p == '[') { dims++; p++; }
            Type *el = parse_desc_type(&p);
            res = make_array_type(el, dims);
            break;
        }
        default: res = make_prim_type(TY_VOID); break;
    }
    *pp = p;
    return res;
}

static Type *desc_return_type(const char *desc) {
    const char *rp = strchr(desc, ')');
    if (!rp) return make_prim_type(TY_VOID);
    rp++;
    return parse_desc_type(&rp);
}

static int desc_param_types(const char *desc, Type **out, int max_p) {
    const char *p = strchr(desc, '(');
    if (!p) return 0;
    p++;
    int n = 0;
    while (*p && *p != ')' && n < max_p) {
        out[n++] = parse_desc_type(&p);
    }
    return n;
}

static ClassDecl *find_class_decl(Codegen *g, const char *internal_name, CompilationUnit **out_cu) {
    for (int u = 0; u < g->nunits; u++) {
        CompilationUnit *cu = g->all_units[u];
        for (int c = 0; c < cu->nclasses; c++) {
            char buf[512];
            if (cu->package_name && cu->package_name[0]) {
                snprintf(buf, sizeof(buf), "%s/%s", cu->package_name, cu->classes[c].name);
                for (char *p = buf; *p; p++) if (*p == '.') *p = '/';
            } else {
                snprintf(buf, sizeof(buf), "%s", cu->classes[c].name);
            }
            if (strcmp(buf, internal_name) == 0) {
                if (out_cu) *out_cu = cu;
                return &cu->classes[c];
            }
        }
    }
    return NULL;
}

/* --- Local Variable Scope --- */
static LocalVar *find_local(Codegen *g, const char *name) {
    for (int i = g->nlocals - 1; i >= 0; i--) {
        if (strcmp(g->locals[i].name, name) == 0) return &g->locals[i];
    }
    return NULL;
}
static int add_local(Codegen *g, const char *name, Type *ty) {
    int slot = g->next_slot;
    g->locals[g->nlocals].name = xstrdup(name);
    g->locals[g->nlocals].ty = ty;
    g->locals[g->nlocals].slot = slot;
    g->locals[g->nlocals].scope_depth = g->scope_depth;
    g->nlocals++;
    g->next_slot += type_is_wide(ty) ? 2 : 1;
    if (g->next_slot > g->max_locals) g->max_locals = g->next_slot;
    return slot;
}
static void push_scope(Codegen *g) { g->scope_depth++; }
static void pop_scope(Codegen *g) {
    while (g->nlocals > 0 && g->locals[g->nlocals - 1].scope_depth == g->scope_depth) {
        g->nlocals--;
    }
    g->scope_depth--;
}

static FieldDecl *find_field(Codegen *g, const char *cls_name, const char *fname, Type **out_ty, bool *out_static) {
    const char *cur = cls_name;
    for (int depth = 0; depth < 32 && cur && cur[0]; depth++) {
        ClassDecl *cd = find_class_decl(g, cur, NULL);
        if (cd) {
            for (int i = 0; i < cd->nfields; i++) {
                if (strcmp(cd->fields[i].name, fname) == 0) {
                    if (out_ty) *out_ty = resolve_type(g, cd->fields[i].ty);
                    if (out_static) *out_static = cd->fields[i].is_static;
                    return &cd->fields[i];
                }
            }
            cur = cd->super_name ? resolve_class_name(g, cd->super_name) : NULL;
            continue;
        }
        ExtClass *ec = load_ext_class(cur);
        if (ec) {
            for (int i = 0; i < ec->nfields; i++) {
                if (strcmp(ec->fields[i].name, fname) == 0) {
                    const char *dp = ec->fields[i].desc;
                    if (out_ty) *out_ty = parse_desc_type(&dp);
                    if (out_static) *out_static = ec->fields[i].is_static;
                    static FieldDecl dummy;
                    dummy.name = ec->fields[i].name;
                    dummy.is_static = ec->fields[i].is_static;
                    return &dummy;
                }
            }
            cur = ec->super_name;
            continue;
        }
        break;
    }
    return NULL;
}

/* --- Bytecode Emission Helpers --- */
static void emit_iconst(Codegen *g, int32_t v) {
    if (v >= -1 && v <= 5) buf_u1(&g->code, (uint8_t)(OP_ICONST_0 + v));
    else if (v >= -128 && v <= 127) { buf_u1(&g->code, OP_BIPUSH); buf_u1(&g->code, (uint8_t)v); }
    else if (v >= -32768 && v <= 32767) { buf_u1(&g->code, OP_SIPUSH); buf_u2(&g->code, (uint16_t)v); }
    else {
        uint16_t idx = cp_int(&g->cp, v);
        if (idx < 256) { buf_u1(&g->code, OP_LDC); buf_u1(&g->code, (uint8_t)idx); }
        else { buf_u1(&g->code, OP_LDC_W); buf_u2(&g->code, idx); }
    }
}

static void emit_load(Codegen *g, Type *t, int slot) {
    uint8_t op = OP_ALOAD;
    if (t->kind == TY_LONG) op = OP_LLOAD;
    else if (t->kind == TY_FLOAT) op = OP_FLOAD;
    else if (t->kind == TY_DOUBLE) op = OP_DLOAD;
    else if (t->kind != TY_CLASS && t->kind != TY_ARRAY && t->kind != TY_NULL) op = OP_ILOAD;
    buf_u1(&g->code, op);
    buf_u1(&g->code, (uint8_t)slot);
}

static void emit_store(Codegen *g, Type *t, int slot) {
    uint8_t op = OP_ASTORE;
    if (t->kind == TY_LONG) op = OP_LSTORE;
    else if (t->kind == TY_FLOAT) op = OP_FSTORE;
    else if (t->kind == TY_DOUBLE) op = OP_DSTORE;
    else if (t->kind != TY_CLASS && t->kind != TY_ARRAY && t->kind != TY_NULL) op = OP_ISTORE;
    buf_u1(&g->code, op);
    buf_u1(&g->code, (uint8_t)slot);
}

static void emit_box(Codegen *g, Type *prim) {
    const char *cls = NULL, *desc = NULL;
    if (prim->kind == TY_INT) { cls = "java/lang/Integer"; desc = "(I)Ljava/lang/Integer;"; }
    else if (prim->kind == TY_LONG) { cls = "java/lang/Long"; desc = "(J)Ljava/lang/Long;"; }
    else if (prim->kind == TY_DOUBLE) { cls = "java/lang/Double"; desc = "(D)Ljava/lang/Double;"; }
    else if (prim->kind == TY_FLOAT) { cls = "java/lang/Float"; desc = "(F)Ljava/lang/Float;"; }
    else if (prim->kind == TY_BOOLEAN) { cls = "java/lang/Boolean"; desc = "(Z)Ljava/lang/Boolean;"; }
    else if (prim->kind == TY_CHAR) { cls = "java/lang/Character"; desc = "(C)Ljava/lang/Character;"; }
    if (cls) {
        buf_u1(&g->code, OP_INVOKESTATIC);
        buf_u2(&g->code, cp_ref(&g->cp, CP_METHODREF, cls, "valueOf", desc));
    }
}

static void emit_unbox(Codegen *g, Type *cls_ty, Type *prim) {
    const char *cls = cls_ty->name;
    if (strcmp(cls, "java/lang/Object") == 0) {
        if (prim->kind == TY_INT) cls = "java/lang/Integer";
        else if (prim->kind == TY_LONG) cls = "java/lang/Long";
        else if (prim->kind == TY_DOUBLE) cls = "java/lang/Double";
        else if (prim->kind == TY_FLOAT) cls = "java/lang/Float";
        else if (prim->kind == TY_BOOLEAN) cls = "java/lang/Boolean";
        else if (prim->kind == TY_CHAR) cls = "java/lang/Character";
        buf_u1(&g->code, OP_CHECKCAST);
        buf_u2(&g->code, cp_class(&g->cp, cls));
    }
    const char *m = NULL, *d = NULL;
    if (prim->kind == TY_INT) { m = "intValue"; d = "()I"; }
    else if (prim->kind == TY_LONG) { m = "longValue"; d = "()J"; }
    else if (prim->kind == TY_DOUBLE) { m = "doubleValue"; d = "()D"; }
    else if (prim->kind == TY_FLOAT) { m = "floatValue"; d = "()F"; }
    else if (prim->kind == TY_BOOLEAN) { m = "booleanValue"; d = "()Z"; }
    else if (prim->kind == TY_CHAR) { m = "charValue"; d = "()C"; }
    if (m) {
        buf_u1(&g->code, OP_INVOKEVIRTUAL);
        buf_u2(&g->code, cp_ref(&g->cp, CP_METHODREF, cls, m, d));
    }
}

static void emit_convert(Codegen *g, Type *from, Type *to) {
    if (!from || !to || type_equals(from, to)) return;
    if (to->kind == TY_CLASS && from->kind != TY_CLASS && from->kind != TY_ARRAY && from->kind != TY_NULL) {
        emit_box(g, from);
        return;
    }
    if (from->kind == TY_CLASS && to->kind != TY_CLASS && to->kind != TY_ARRAY && to->kind != TY_VOID) {
        emit_unbox(g, from, to);
        return;
    }
    if (from->kind == TY_CLASS && strcmp(from->name, "java/lang/Object") == 0 &&
        ((to->kind == TY_CLASS && strcmp(to->name, "java/lang/Object") != 0) || to->kind == TY_ARRAY)) {
        char desc[256];
        if (to->kind == TY_CLASS) snprintf(desc, sizeof(desc), "%s", to->name);
        else type_to_descriptor(to, desc, sizeof(desc));
        buf_u1(&g->code, OP_CHECKCAST);
        buf_u2(&g->code, cp_class(&g->cp, desc));
        return;
    }
    if (!type_is_numeric(from) || !type_is_numeric(to)) return;
    if (from->kind == TY_BYTE || from->kind == TY_SHORT || from->kind == TY_CHAR) {
        if (to->kind == TY_LONG) buf_u1(&g->code, OP_I2L);
        else if (to->kind == TY_FLOAT) buf_u1(&g->code, OP_I2F);
        else if (to->kind == TY_DOUBLE) buf_u1(&g->code, OP_I2D);
        else if (to->kind == TY_BYTE) buf_u1(&g->code, OP_I2B);
        else if (to->kind == TY_CHAR) buf_u1(&g->code, OP_I2C);
        else if (to->kind == TY_SHORT) buf_u1(&g->code, OP_I2S);
        return;
    }
    if (from->kind == TY_INT) {
        if (to->kind == TY_LONG) buf_u1(&g->code, OP_I2L);
        else if (to->kind == TY_FLOAT) buf_u1(&g->code, OP_I2F);
        else if (to->kind == TY_DOUBLE) buf_u1(&g->code, OP_I2D);
        else if (to->kind == TY_BYTE) buf_u1(&g->code, OP_I2B);
        else if (to->kind == TY_CHAR) buf_u1(&g->code, OP_I2C);
        else if (to->kind == TY_SHORT) buf_u1(&g->code, OP_I2S);
    } else if (from->kind == TY_LONG) {
        if (to->kind == TY_INT) buf_u1(&g->code, OP_L2I);
        else if (to->kind == TY_FLOAT) buf_u1(&g->code, OP_L2F);
        else if (to->kind == TY_DOUBLE) buf_u1(&g->code, OP_L2D);
    } else if (from->kind == TY_FLOAT) {
        if (to->kind == TY_INT) buf_u1(&g->code, OP_F2I);
        else if (to->kind == TY_LONG) buf_u1(&g->code, OP_F2L);
        else if (to->kind == TY_DOUBLE) buf_u1(&g->code, OP_F2D);
    } else if (from->kind == TY_DOUBLE) {
        if (to->kind == TY_INT) buf_u1(&g->code, OP_D2I);
        else if (to->kind == TY_LONG) buf_u1(&g->code, OP_D2L);
        else if (to->kind == TY_FLOAT) buf_u1(&g->code, OP_D2F);
    }
}

static Type *promote_binary(Type *a, Type *b) {
    if (a->kind == TY_DOUBLE || b->kind == TY_DOUBLE) return make_prim_type(TY_DOUBLE);
    if (a->kind == TY_FLOAT || b->kind == TY_FLOAT) return make_prim_type(TY_FLOAT);
    if (a->kind == TY_LONG || b->kind == TY_LONG) return make_prim_type(TY_LONG);
    return make_prim_type(TY_INT);
}

static bool is_string_type(Type *t) {
    return t && t->kind == TY_CLASS && strcmp(t->name, "java/lang/String") == 0;
}

static Type *emit_expr(Codegen *g, Expr *e, bool need_val);
static Type *emit_expr_typed(Codegen *g, Expr *e, bool need_val, Type *target_ty);
static void emit_stmt(Codegen *g, Stmt *s);

static void emit_append_sb(Codegen *g, Type *t) {
    const char *desc = "(Ljava/lang/Object;)Ljava/lang/StringBuilder;";
    if (is_string_type(t)) desc = "(Ljava/lang/String;)Ljava/lang/StringBuilder;";
    else if (t->kind == TY_INT || t->kind == TY_BYTE || t->kind == TY_SHORT) desc = "(I)Ljava/lang/StringBuilder;";
    else if (t->kind == TY_LONG) desc = "(J)Ljava/lang/StringBuilder;";
    else if (t->kind == TY_FLOAT) desc = "(F)Ljava/lang/StringBuilder;";
    else if (t->kind == TY_DOUBLE) desc = "(D)Ljava/lang/StringBuilder;";
    else if (t->kind == TY_CHAR) desc = "(C)Ljava/lang/StringBuilder;";
    else if (t->kind == TY_BOOLEAN) desc = "(Z)Ljava/lang/StringBuilder;";
    buf_u1(&g->code, OP_INVOKEVIRTUAL);
    buf_u2(&g->code, cp_ref(&g->cp, CP_METHODREF, "java/lang/StringBuilder", "append", desc));
}

static int emit_jump(Codegen *g, uint8_t op) {
    buf_u1(&g->code, op);
    int pos = g->code.len;
    buf_u2(&g->code, 0);
    return pos;
}

static void patch_jump_here(Codegen *g, int patch_pos) {
    int16_t off = (int16_t)(g->code.len - (patch_pos - 1));
    patch_i2(&g->code, patch_pos, off);
}

static void emit_cond_jump_false(Codegen *g, Expr *e, int *patches, int *np) {
    emit_expr(g, e, true);
    patches[(*np)++] = emit_jump(g, OP_IFEQ);
}

static void emit_pop(Codegen *g, Type *t) {
    if (!t || t->kind == TY_VOID) return;
    buf_u1(&g->code, type_is_wide(t) ? OP_POP2 : OP_POP);
}

/* Is class `from` (internal name) a subtype of / implementer of `to`? Walks source decls and external classes. */
static bool class_assignable(Codegen *g, const char *from, const char *to, int depth) {
    if (!from || !to) return false;
    if (strcmp(from, to) == 0 || strcmp(to, "java/lang/Object") == 0) return true;
    if (depth > 24) return false;
    CompilationUnit *dcu = NULL;
    ClassDecl *cd = find_class_decl(g, from, &dcu);
    if (cd) {
        /* resolve the declaring file's simple names in that file's own import context */
        CompilationUnit *saved = g->cu;
        if (dcu) g->cu = dcu;
        char *ifn[32]; int nif = 0;
        for (int i = 0; i < cd->ninterfaces && nif < 32; i++) ifn[nif++] = resolve_class_name(g, cd->interfaces[i]);
        char *sup = cd->super_name ? resolve_class_name(g, cd->super_name) : xstrdup("java/lang/Object");
        g->cu = saved;
        bool ok = false;
        for (int i = 0; i < nif && !ok; i++) ok = class_assignable(g, ifn[i], to, depth + 1);
        if (!ok && strcmp(sup, from) != 0) ok = class_assignable(g, sup, to, depth + 1);
        for (int i = 0; i < nif; i++) free(ifn[i]);
        free(sup);
        return ok;
    }
    ExtClass *ec = load_ext_class(from);
    if (ec) {
        for (int i = 0; i < ec->nifaces; i++)
            if (class_assignable(g, ec->ifaces[i], to, depth + 1)) return true;
        return ec->super_name && strcmp(ec->super_name, from) != 0 && class_assignable(g, ec->super_name, to, depth + 1);
    }
    return false;
}

static bool match_method_args(Codegen *g, Type **param_tys, int np, Type **arg_tys, int na, bool exact) {
    if (np != na) return false;
    for (int i = 0; i < np; i++) {
        if (exact) {
            if (!type_equals(param_tys[i], arg_tys[i])) return false;
        } else {
            if (type_equals(param_tys[i], arg_tys[i])) continue;
            if (type_is_numeric(param_tys[i]) && type_is_numeric(arg_tys[i])) continue;
            if (param_tys[i]->kind == TY_CLASS && strcmp(param_tys[i]->name, "java/lang/Object") == 0) continue;
            if (param_tys[i]->kind == TY_CLASS && arg_tys[i]->kind == TY_NULL) continue;
            if (param_tys[i]->kind == TY_CLASS && strcmp(param_tys[i]->name, "java/lang/CharSequence") == 0 &&
                is_string_type(arg_tys[i])) continue;
            if (param_tys[i]->kind == TY_CLASS && arg_tys[i]->kind == TY_CLASS &&
                class_assignable(g, arg_tys[i]->name, param_tys[i]->name, 0)) continue;
            return false;
        }
    }
    return true;
}

static bool lookup_method(Codegen *g, const char *cls, const char *mname,
                          Type **arg_tys, int nargs,
                          char *out_desc, size_t dsz, bool *out_static, Type **out_ret, bool *out_iface) {
    if (out_iface) *out_iface = false;
    const char *cur = cls;
    for (int depth = 0; depth < 16 && cur; depth++) {
        CompilationUnit *dcu = NULL;
        ClassDecl *cd = find_class_decl(g, cur, &dcu);
        if (cd) {
            CompilationUnit *saved_cu = g->cu;
            if (dcu) g->cu = dcu;   /* resolve parameter/return type names in the declaring file's context */
            for (int pass = 0; pass < 2; pass++) {
                for (int i = 0; i < cd->nmethods; i++) {
                    MethodDecl *m = &cd->methods[i];
                    if (strcmp(m->name, mname) != 0) continue;
                    Type *ptys[32];
                    for (int k = 0; k < m->nparams && k < 32; k++) ptys[k] = resolve_type(g, m->params[k].ty);
                    if (match_method_args(g, ptys, m->nparams, arg_tys, nargs, pass == 0)) {
                        char buf[512] = "(";
                        for (int k = 0; k < m->nparams; k++) {
                            char td[128]; type_to_descriptor(ptys[k], td, sizeof(td));
                            strncat(buf, td, sizeof(buf) - strlen(buf) - 1);
                        }
                        strncat(buf, ")", sizeof(buf) - strlen(buf) - 1);
                        Type *rty = resolve_type(g, m->ret_ty);
                        char rd[128]; type_to_descriptor(rty, rd, sizeof(rd));
                        strncat(buf, rd, sizeof(buf) - strlen(buf) - 1);
                        snprintf(out_desc, dsz, "%s", buf);
                        if (out_static) *out_static = m->is_static;
                        if (out_ret) *out_ret = rty;
                        if (out_iface) *out_iface = cd->is_interface && !m->is_static;
                        g->cu = saved_cu;
                        return true;
                    }
                }
            }
            cur = cd->super_name ? resolve_class_name(g, cd->super_name) : "java/lang/Object";
            g->cu = saved_cu;
            continue;
        }
        ExtClass *ec = load_ext_class(cur);
        if (ec) {
            for (int pass = 0; pass < 2; pass++) {
                for (int i = 0; i < ec->nmethods; i++) {
                    if (strcmp(ec->methods[i].name, mname) != 0) continue;
                    Type *ptys[32];
                    int np = desc_param_types(ec->methods[i].desc, ptys, 32);
                    if (match_method_args(g, ptys, np, arg_tys, nargs, pass == 0)) {
                        snprintf(out_desc, dsz, "%s", ec->methods[i].desc);
                        if (out_static) *out_static = ec->methods[i].is_static;
                        if (out_ret) *out_ret = desc_return_type(ec->methods[i].desc);
                        if (out_iface) *out_iface = ec->is_interface && !ec->methods[i].is_static;
                        return true;
                    }
                }
            }
            for (int k = 0; k < ec->nifaces; k++) {
                if (lookup_method(g, ec->ifaces[k], mname, arg_tys, nargs, out_desc, dsz, out_static, out_ret, out_iface)) {
                    if (out_iface) *out_iface = ec->is_interface;
                    return true;
                }
            }
            cur = ec->super_name;
            continue;
        }
        break;
    }

    for (int pass = 0; pass < 2; pass++) {
        for (int i = 0; JDK_METHODS[i].cls; i++) {
            if (strcmp(JDK_METHODS[i].cls, cls) == 0 && strcmp(JDK_METHODS[i].name, mname) == 0) {
                Type *ptys[16];
                int np = desc_param_types(JDK_METHODS[i].desc, ptys, 16);
                if (match_method_args(g, ptys, np, arg_tys, nargs, pass == 0)) {
                    snprintf(out_desc, dsz, "%s", JDK_METHODS[i].desc);
                    if (out_static) *out_static = JDK_METHODS[i].is_static;
                    if (out_ret) *out_ret = desc_return_type(JDK_METHODS[i].desc);
                    if (out_iface) *out_iface = JDK_METHODS[i].is_iface && !JDK_METHODS[i].is_static;
                    return true;
                }
            }
        }
    }

    char buf[512] = "(";
    for (int i = 0; i < nargs; i++) {
        char td[128]; type_to_descriptor(arg_tys[i], td, sizeof(td));
        strncat(buf, td, sizeof(buf) - strlen(buf) - 1);
    }
    strncat(buf, ")V", sizeof(buf) - strlen(buf) - 1);
    snprintf(out_desc, dsz, "%s", buf);
    if (out_ret) *out_ret = make_prim_type(TY_VOID);
    return false;
}

static void emit_array_store_op(Codegen *g, Type *elem_ty) {
    switch (elem_ty->kind) {
        case TY_BOOLEAN: case TY_BYTE: buf_u1(&g->code, OP_BASTORE); break;
        case TY_CHAR: buf_u1(&g->code, OP_CASTORE); break;
        case TY_SHORT: buf_u1(&g->code, OP_SASTORE); break;
        case TY_INT: buf_u1(&g->code, OP_IASTORE); break;
        case TY_LONG: buf_u1(&g->code, OP_LASTORE); break;
        case TY_FLOAT: buf_u1(&g->code, OP_FASTORE); break;
        case TY_DOUBLE: buf_u1(&g->code, OP_DASTORE); break;
        default: buf_u1(&g->code, OP_AASTORE); break;
    }
}

static void emit_array_load_op(Codegen *g, Type *elem_ty) {
    switch (elem_ty->kind) {
        case TY_BOOLEAN: case TY_BYTE: buf_u1(&g->code, OP_BALOAD); break;
        case TY_CHAR: buf_u1(&g->code, OP_CALOAD); break;
        case TY_SHORT: buf_u1(&g->code, OP_SALOAD); break;
        case TY_INT: buf_u1(&g->code, OP_IALOAD); break;
        case TY_LONG: buf_u1(&g->code, OP_LALOAD); break;
        case TY_FLOAT: buf_u1(&g->code, OP_FALOAD); break;
        case TY_DOUBLE: buf_u1(&g->code, OP_DALOAD); break;
        default: buf_u1(&g->code, OP_AALOAD); break;
    }
}

static uint8_t compound_binop(TokenKind op, Type *pty) {
    bool is_l = (pty->kind == TY_LONG), is_f = (pty->kind == TY_FLOAT), is_d = (pty->kind == TY_DOUBLE);
    if (op == TOK_PLUSEQ) return is_d ? OP_DADD : is_f ? OP_FADD : is_l ? OP_LADD : OP_IADD;
    if (op == TOK_MINUSEQ) return is_d ? OP_DSUB : is_f ? OP_FSUB : is_l ? OP_LSUB : OP_ISUB;
    if (op == TOK_STAREQ) return is_d ? OP_DMUL : is_f ? OP_FMUL : is_l ? OP_LMUL : OP_IMUL;
    if (op == TOK_SLASHEQ) return is_d ? OP_DDIV : is_f ? OP_FDIV : is_l ? OP_LDIV : OP_IDIV;
    if (op == TOK_PERCENTEQ) return is_d ? OP_DREM : is_f ? OP_FREM : is_l ? OP_LREM : OP_IREM;
    if (op == TOK_AMPEQ) return is_l ? OP_LAND : OP_IAND;
    if (op == TOK_PIPEEQ) return is_l ? OP_LOR : OP_IOR;
    if (op == TOK_CARETEQ) return is_l ? OP_LXOR : OP_IXOR;
    if (op == TOK_LSHIFTEQ) return is_l ? OP_LSHL : OP_ISHL;
    if (op == TOK_RSHIFTEQ) return is_l ? OP_LSHR : OP_ISHR;
    if (op == TOK_URSHIFTEQ) return is_l ? OP_LUSHR : OP_IUSHR;
    return OP_IADD;
}

static Type *emit_lvalue_assign(Codegen *g, Expr *lhs, Expr *rhs, TokenKind op, bool need_val) {
    if (lhs->kind == EXPR_IDENT) {
        if (strcmp(lhs->u.sval, "_") == 0) {
            Type *rty = emit_expr(g, rhs, need_val);
            return rty;
        }
        LocalVar *lv = find_local(g, lhs->u.sval);
        if (lv) {
            if (op == TOK_EQ) {
                Type *rty = emit_expr_typed(g, rhs, true, lv->ty);
                emit_convert(g, rty, lv->ty);
                if (need_val) buf_u1(&g->code, type_is_wide(lv->ty) ? OP_DUP2 : OP_DUP);
                emit_store(g, lv->ty, lv->slot);
            } else if (is_string_type(lv->ty) && op == TOK_PLUSEQ) {
                buf_u1(&g->code, OP_NEW);
                buf_u2(&g->code, cp_class(&g->cp, "java/lang/StringBuilder"));
                buf_u1(&g->code, OP_DUP);
                buf_u1(&g->code, OP_INVOKESPECIAL);
                buf_u2(&g->code, cp_ref(&g->cp, CP_METHODREF, "java/lang/StringBuilder", "<init>", "()V"));
                emit_load(g, lv->ty, lv->slot);
                emit_append_sb(g, lv->ty);
                Type *r2 = emit_expr(g, rhs, true);
                emit_append_sb(g, r2);
                buf_u1(&g->code, OP_INVOKEVIRTUAL);
                buf_u2(&g->code, cp_ref(&g->cp, CP_METHODREF, "java/lang/StringBuilder", "toString", "()Ljava/lang/String;"));
                if (need_val) buf_u1(&g->code, OP_DUP);
                emit_store(g, lv->ty, lv->slot);
            } else {
                emit_load(g, lv->ty, lv->slot);
                Type *rty = emit_expr(g, rhs, true);
                Type *pty = promote_binary(lv->ty, rty);
                emit_convert(g, rty, pty);
                buf_u1(&g->code, compound_binop(op, pty));
                emit_convert(g, pty, lv->ty);
                if (need_val) buf_u1(&g->code, type_is_wide(lv->ty) ? OP_DUP2 : OP_DUP);
                emit_store(g, lv->ty, lv->slot);
            }
            return lv->ty;
        }
        Type *fty = NULL;
        bool fstatic = false;
        FieldDecl *fd = find_field(g, g->internal_name, lhs->u.sval, &fty, &fstatic);
        if (fd) {
            char fdesc[128]; type_to_descriptor(fty, fdesc, sizeof(fdesc));
            uint16_t fref = cp_ref(&g->cp, CP_FIELDREF, g->internal_name, fd->name, fdesc);
            if (op == TOK_EQ) {
                if (!fstatic) buf_u1(&g->code, OP_ALOAD_0);
                Type *rty = emit_expr_typed(g, rhs, true, fty);
                emit_convert(g, rty, fty);
                if (need_val) buf_u1(&g->code, type_is_wide(fty) ? (fstatic ? OP_DUP2 : OP_DUP2_X1) : (fstatic ? OP_DUP : OP_DUP_X1));
                buf_u1(&g->code, fstatic ? OP_PUTSTATIC : OP_PUTFIELD);
                buf_u2(&g->code, fref);
            } else {
                if (fstatic) {
                    buf_u1(&g->code, OP_GETSTATIC); buf_u2(&g->code, fref);
                } else {
                    buf_u1(&g->code, OP_ALOAD_0); buf_u1(&g->code, OP_DUP);
                    buf_u1(&g->code, OP_GETFIELD); buf_u2(&g->code, fref);
                }
                Type *rty = emit_expr(g, rhs, true);
                Type *pty = promote_binary(fty, rty);
                emit_convert(g, rty, pty);
                buf_u1(&g->code, compound_binop(op, pty));
                emit_convert(g, pty, fty);
                if (need_val) buf_u1(&g->code, type_is_wide(fty) ? (fstatic ? OP_DUP2 : OP_DUP2_X1) : (fstatic ? OP_DUP : OP_DUP_X1));
                buf_u1(&g->code, fstatic ? OP_PUTSTATIC : OP_PUTFIELD);
                buf_u2(&g->code, fref);
            }
            return fty;
        }
    } else if (lhs->kind == EXPR_MEMBER) {
        if (lhs->u.mem.obj->kind == EXPR_IDENT && !find_local(g, lhs->u.mem.obj->u.sval)) {
            char *cname = resolve_class_name(g, lhs->u.mem.obj->u.sval);
            Type *fty = NULL; bool fstatic = false;
            FieldDecl *fd = find_field(g, cname, lhs->u.mem.field, &fty, &fstatic);
            if (fd && fstatic) {
                char fdesc[128]; type_to_descriptor(fty, fdesc, sizeof(fdesc));
                uint16_t fref = cp_ref(&g->cp, CP_FIELDREF, cname, fd->name, fdesc);
                if (op != TOK_EQ) { buf_u1(&g->code, OP_GETSTATIC); buf_u2(&g->code, fref); }
                Type *rty = emit_expr(g, rhs, true);
                if (op != TOK_EQ) {
                    Type *pty = promote_binary(fty, rty);
                    emit_convert(g, rty, pty);
                    buf_u1(&g->code, compound_binop(op, pty));
                    emit_convert(g, pty, fty);
                } else {
                    emit_convert(g, rty, fty);
                }
                if (need_val) buf_u1(&g->code, type_is_wide(fty) ? OP_DUP2 : OP_DUP);
                buf_u1(&g->code, OP_PUTSTATIC); buf_u2(&g->code, fref);
                return fty;
            }
        }
        Type *oty = emit_expr(g, lhs->u.mem.obj, true);
        Type *fty = make_prim_type(TY_INT);
        find_field(g, oty->name, lhs->u.mem.field, &fty, NULL);
        char fdesc[128]; type_to_descriptor(fty, fdesc, sizeof(fdesc));
        uint16_t fref = cp_ref(&g->cp, CP_FIELDREF, oty->name, lhs->u.mem.field, fdesc);
        if (op == TOK_EQ) {
            Type *rty = emit_expr(g, rhs, true);
            emit_convert(g, rty, fty);
        } else {
            buf_u1(&g->code, OP_DUP);
            buf_u1(&g->code, OP_GETFIELD); buf_u2(&g->code, fref);
            Type *rty = emit_expr(g, rhs, true);
            Type *pty = promote_binary(fty, rty);
            emit_convert(g, rty, pty);
            buf_u1(&g->code, compound_binop(op, pty));
            emit_convert(g, pty, fty);
        }
        if (need_val) buf_u1(&g->code, type_is_wide(fty) ? OP_DUP2_X1 : OP_DUP_X1);
        buf_u1(&g->code, OP_PUTFIELD);
        buf_u2(&g->code, fref);
        return fty;
    } else if (lhs->kind == EXPR_INDEX) {
        Type *aty = emit_expr(g, lhs->u.idx.arr, true);
        Type *ity = emit_expr(g, lhs->u.idx.idx, true);
        emit_convert(g, ity, make_prim_type(TY_INT));
        Type *elem_ty = (aty->kind == TY_ARRAY) ?
            (aty->dims > 1 ? make_array_type(aty->elem, aty->dims - 1) : aty->elem) :
            make_prim_type(TY_INT);
        if (op == TOK_EQ) {
            Type *rty = emit_expr(g, rhs, true);
            emit_convert(g, rty, elem_ty);
        } else {
            buf_u1(&g->code, OP_DUP2);
            emit_array_load_op(g, elem_ty);
            Type *rty = emit_expr(g, rhs, true);
            Type *pty = promote_binary(elem_ty, rty);
            emit_convert(g, rty, pty);
            buf_u1(&g->code, compound_binop(op, pty));
            emit_convert(g, pty, elem_ty);
        }
        if (need_val) buf_u1(&g->code, type_is_wide(elem_ty) ? OP_DUP2_X2 : OP_DUP_X2);
        emit_array_store_op(g, elem_ty);
        return elem_ty;
    }
    compile_error(g->cu->filename, lhs->line, "invalid assignment target");
    return make_prim_type(TY_INT);
}

static void emit_rel_op_true(Codegen *g, TokenKind op, Type *ty, int *true_patch) {
    if (ty->kind == TY_CLASS || ty->kind == TY_ARRAY || ty->kind == TY_NULL) {
        *true_patch = emit_jump(g, (op == TOK_EQEQ) ? OP_IF_ACMPEQ : OP_IF_ACMPNE);
        return;
    }
    if (ty->kind == TY_LONG) buf_u1(&g->code, OP_LCMP);
    else if (ty->kind == TY_FLOAT) buf_u1(&g->code, OP_FCMPL);
    else if (ty->kind == TY_DOUBLE) buf_u1(&g->code, OP_DCMPL);
    else {
        uint8_t jmp = OP_IF_ICMPEQ;
        switch (op) {
            case TOK_EQEQ: jmp = OP_IF_ICMPEQ; break;
            case TOK_NEQ: jmp = OP_IF_ICMPNE; break;
            case TOK_LT: jmp = OP_IF_ICMPLT; break;
            case TOK_LE: jmp = OP_IF_ICMPLE; break;
            case TOK_GT: jmp = OP_IF_ICMPGT; break;
            case TOK_GE: jmp = OP_IF_ICMPGE; break;
            default: break;
        }
        *true_patch = emit_jump(g, jmp);
        return;
    }
    uint8_t jmp = OP_IFEQ;
    switch (op) {
        case TOK_EQEQ: jmp = OP_IFEQ; break;
        case TOK_NEQ: jmp = OP_IFNE; break;
        case TOK_LT: jmp = OP_IFLT; break;
        case TOK_LE: jmp = OP_IFLE; break;
        case TOK_GT: jmp = OP_IFGT; break;
        case TOK_GE: jmp = OP_IFGE; break;
        default: break;
    }
    *true_patch = emit_jump(g, jmp);
}

static Type *emit_switch_common(Codegen *g, Expr *sw_expr, SwitchCase *cases, int ncases, bool is_expr, bool need_val) {
    Type *sty = emit_expr(g, sw_expr, true);
    int val_slot = add_local(g, "$sw", sty);
    emit_store(g, sty, val_slot);

    int *case_jumps = xmalloc((size_t)(ncases * 8 + 4) * sizeof(int));
    int *case_jump_cnt = xcalloc((size_t)ncases, sizeof(int));
    int *case_jump_off = xcalloc((size_t)ncases, sizeof(int));
    int total_cj = 0;
    int def_idx = -1;

    for (int i = 0; i < ncases; i++) {
        if (cases[i].is_default) {
            def_idx = i;
        } else {
            case_jump_off[i] = total_cj;
            for (int l = 0; l < cases[i].nlabels; l++) {
                emit_load(g, sty, val_slot);
                Type *lty = emit_expr(g, cases[i].labels[l], true);
                if (is_string_type(sty)) {
                    buf_u1(&g->code, OP_INVOKEVIRTUAL);
                    buf_u2(&g->code, cp_ref(&g->cp, CP_METHODREF, "java/lang/String", "equals", "(Ljava/lang/Object;)Z"));
                    case_jumps[total_cj++] = emit_jump(g, OP_IFNE);
                } else {
                    emit_convert(g, lty, sty);
                    case_jumps[total_cj++] = emit_jump(g, OP_IF_ICMPEQ);
                }
                case_jump_cnt[i]++;
            }
        }
    }
    int def_jump = emit_jump(g, OP_GOTO);

    int brk[64];
    LoopCtx *lc = &g->loops[g->nloops++];
    lc->break_patches = brk; lc->nbreak = 0;
    lc->ncont = 0; lc->allow_continue = false;

    int prev_nyields = g->nyields;
    int *prev_yp = g->yield_patches;
    int prev_yslot = g->yield_slot;
    Type *prev_yty = g->yield_ty;

    int ypatches[64];
    int yslot = -1;
    Type *res_ty = make_prim_type(TY_VOID);
    if (is_expr) {
        g->yield_patches = ypatches;
        g->nyields = 0;
        yslot = add_local(g, "$swres", make_class_type("java/lang/Object"));
        g->yield_slot = yslot;
        g->yield_ty = NULL;
    }

    int arrow_end_jumps[64], naej = 0;
    for (int i = 0; i < ncases; i++) {
        if (i == def_idx) patch_jump_here(g, def_jump);
        else {
            for (int k = 0; k < case_jump_cnt[i]; k++) {
                patch_jump_here(g, case_jumps[case_jump_off[i] + k]);
            }
        }
        if (cases[i].arrow_expr) {
            if (is_expr) {
                Type *et = emit_expr(g, cases[i].arrow_expr, true);
                if (!g->yield_ty) g->yield_ty = et;
                emit_convert(g, et, g->yield_ty);
                emit_store(g, g->yield_ty, yslot);
            } else {
                emit_expr(g, cases[i].arrow_expr, false);
            }
            arrow_end_jumps[naej++] = emit_jump(g, OP_GOTO);
        } else {
            for (int j = 0; j < cases[i].nstmts; j++) emit_stmt(g, cases[i].stmts[j]);
            if (cases[i].is_arrow) arrow_end_jumps[naej++] = emit_jump(g, OP_GOTO);
        }
    }
    if (def_idx < 0) patch_jump_here(g, def_jump);
    for (int i = 0; i < lc->nbreak; i++) patch_jump_here(g, lc->break_patches[i]);
    for (int i = 0; i < naej; i++) patch_jump_here(g, arrow_end_jumps[i]);

    if (is_expr) {
        for (int i = 0; i < g->nyields; i++) patch_jump_here(g, g->yield_patches[i]);
        res_ty = g->yield_ty ? g->yield_ty : make_prim_type(TY_INT);
        if (need_val) emit_load(g, res_ty, yslot);
        g->nyields = prev_nyields;
        g->yield_patches = prev_yp;
        g->yield_slot = prev_yslot;
        g->yield_ty = prev_yty;
    }

    free(case_jumps); free(case_jump_cnt); free(case_jump_off);
    g->nloops--;
    return res_ty;
}


/* --- Helpers for Nested, Anonymous, Lambda, and Method Reference Support --- */
static bool is_interface_name(Codegen *g, const char *iname) {
    if (!iname) return false;
    ClassDecl *cd = find_class_decl(g, iname, NULL);
    if (cd) return cd->is_interface;
    ExtClass *ec = load_ext_class(iname);
    if (ec) return ec->is_interface;
    static const char *KNOWN_IFACES[] = {
        "java/lang/Runnable", "java/lang/Comparable", "java/lang/Iterable",
        "java/lang/AutoCloseable", "java/lang/CharSequence",
        "java/util/Comparator", "java/util/concurrent/Callable",
        "java/util/List", "java/util/Set", "java/util/Map", "java/util/Collection",
        "java/util/function/Function", "java/util/function/BiFunction",
        "java/util/function/Predicate", "java/util/function/BiPredicate",
        "java/util/function/Consumer", "java/util/function/BiConsumer",
        "java/util/function/Supplier", "java/util/function/UnaryOperator",
        "java/util/function/BinaryOperator", "java/util/function/IntUnaryOperator",
        "java/util/function/IntBinaryOperator", "java/util/function/IntPredicate",
        "java/util/function/IntConsumer", "java/util/function/IntSupplier",
        "java/util/function/IntFunction", "java/util/function/ToIntFunction",
        "java/util/function/LongUnaryOperator", "java/util/function/DoubleUnaryOperator",
        NULL
    };
    for (int i = 0; KNOWN_IFACES[i]; i++) {
        if (strcmp(iname, KNOWN_IFACES[i]) == 0) return true;
    }
    return false;
}

static bool has_own_or_super_field(Codegen *g, const char *cls_name, const char *fname) {
    const char *cur = cls_name;
    for (int d = 0; d < 16 && cur; d++) {
        if (find_field(g, cur, fname, NULL, NULL)) return true;
        ClassDecl *cd = find_class_decl(g, cur, NULL);
        if (cd) { cur = cd->super_name ? resolve_class_name(g, cd->super_name) : "java/lang/Object"; continue; }
        ExtClass *ec = load_ext_class(cur);
        if (ec) { cur = ec->super_name; continue; }
        break;
    }
    return false;
}

static bool has_own_or_super_method(Codegen *g, const char *cls_name, const char *mname) {
    const char *cur = cls_name;
    for (int d = 0; d < 16 && cur; d++) {
        ClassDecl *cd = find_class_decl(g, cur, NULL);
        if (cd) {
            for (int i = 0; i < cd->nmethods; i++) {
                if (strcmp(cd->methods[i].name, mname) == 0) return true;
            }
            cur = cd->super_name ? resolve_class_name(g, cd->super_name) : "java/lang/Object";
            continue;
        }
        ExtClass *ec = load_ext_class(cur);
        if (ec) {
            for (int i = 0; i < ec->nmethods; i++) {
                if (strcmp(ec->methods[i].name, mname) == 0) return true;
            }
            cur = ec->super_name;
            continue;
        }
        break;
    }
    return false;
}

/* Resolve Outer.Inner.Sub expressions to internal class name if root is not a local/field */
static bool is_known_class(Codegen *g, const char *iname) {
    if (!iname) return false;
    if (find_class_decl(g, iname, NULL) || load_ext_class(iname)) return true;
    if (strcmp(iname, "java/lang/System") == 0 || strcmp(iname, "java/lang/Math") == 0 ||
        strcmp(iname, "java/lang/String") == 0 || strcmp(iname, "java/lang/Object") == 0 ||
        strcmp(iname, "java/lang/Integer") == 0 || strcmp(iname, "java/lang/Thread") == 0 ||
        strcmp(iname, "java/util/Arrays") == 0 || strcmp(iname, "java/util/Collections") == 0 ||
        strcmp(iname, "java/util/Objects") == 0) return true;
    return false;
}

static char *try_resolve_static_class_expr(Codegen *g, Expr *e) {
    if (!e) return NULL;
    if (e->kind == EXPR_IDENT) {
        if (find_local(g, e->u.sval)) return NULL;
        if (has_own_or_super_field(g, g->internal_name, e->u.sval)) return NULL;
        /* Check if it's an outer field via this$0 */
        const char *cur = g->internal_name;
        for (int d = 0; d < 8; d++) {
            Type *t0 = NULL;
            if (!find_field(g, cur, "this$0", &t0, NULL) || !t0 || t0->kind != TY_CLASS) break;
            if (has_own_or_super_field(g, t0->name, e->u.sval)) return NULL;
            cur = t0->name;
        }
        return resolve_class_name(g, e->u.sval);
    }
    if (e->kind == EXPR_MEMBER) {
        char *base = try_resolve_static_class_expr(g, e->u.mem.obj);
        if (!base) return NULL;
        char buf[768];
        snprintf(buf, sizeof(buf), "%s$%s", base, e->u.mem.field);
        if (is_known_class(g, buf)) {
            free(base);
            return xstrdup(buf);
        }
        if (is_known_class(g, base)) {
            /* base is a class, so e->u.mem.field is a static field on base, NOT a class */
            free(base);
            return NULL;
        }
        /* Package-qualified class e.g. java.lang.Math */
        snprintf(buf, sizeof(buf), "%s/%s", base, e->u.mem.field);
        free(base);
        return xstrdup(buf);
    }
    return NULL;
}

/* Emit aload_0 + this$0 chain to reach an enclosing class that has field/method or matches target_outer */
static int emit_outer_chain_for_class(Codegen *g, const char *target_outer, char *out_cls, size_t sz) {
    int hops = 0;
    const char *cur = g->internal_name;
    for (int d = 0; d < 8; d++) {
        Type *t0 = NULL;
        if (!find_field(g, cur, "this$0", &t0, NULL) || !t0 || t0->kind != TY_CLASS) break;
        hops++;
        if (strcmp(t0->name, target_outer) == 0) {
            snprintf(out_cls, sz, "%s", t0->name);
            buf_u1(&g->code, OP_ALOAD_0);
            const char *c2 = g->internal_name;
            for (int h = 0; h < hops; h++) {
                Type *tt = NULL;
                find_field(g, c2, "this$0", &tt, NULL);
                char td[256]; type_to_descriptor(tt, td, sizeof(td));
                buf_u1(&g->code, OP_GETFIELD);
                buf_u2(&g->code, cp_ref(&g->cp, CP_FIELDREF, c2, "this$0", td));
                c2 = tt->name;
            }
            return hops;
        }
        cur = t0->name;
    }
    return 0;
}

typedef struct {
    char **names;
    Type **tys;
    int n;
    int cap;
    bool needs_this;
    char **excluded;
    int nexcluded;
} CapSet;

static bool cap_is_excluded(CapSet *cs, const char *name) {
    for (int i = 0; i < cs->nexcluded; i++) {
        if (strcmp(cs->excluded[i], name) == 0) return true;
    }
    return false;
}

static void cap_add_excluded(CapSet *cs, const char *name) {
    cs->excluded = xrealloc(cs->excluded, (size_t)(cs->nexcluded + 1) * sizeof(char *));
    cs->excluded[cs->nexcluded++] = xstrdup(name);
}

static void cap_add_var(CapSet *cs, const char *name, Type *ty) {
    for (int i = 0; i < cs->n; i++) {
        if (strcmp(cs->names[i], name) == 0) return;
    }
    if (cs->n >= cs->cap) {
        cs->cap = cs->cap ? cs->cap * 2 : 8;
        cs->names = xrealloc(cs->names, (size_t)cs->cap * sizeof(char *));
        cs->tys = xrealloc(cs->tys, (size_t)cs->cap * sizeof(Type *));
    }
    cs->names[cs->n] = xstrdup(name);
    cs->tys[cs->n] = ty;
    cs->n++;
}

static void scan_caps_stmt(Codegen *g, Stmt *s, CapSet *cs, ClassDecl *target_cd);

static void scan_caps_expr(Codegen *g, Expr *e, CapSet *cs, ClassDecl *target_cd) {
    if (!e) return;
    switch (e->kind) {
        case EXPR_IDENT: {
            const char *nm = e->u.sval;
            if (cap_is_excluded(cs, nm)) break;
            if (target_cd) {
                bool is_f = false;
                for (int i = 0; i < target_cd->nfields; i++) {
                    if (strcmp(target_cd->fields[i].name, nm) == 0) { is_f = true; break; }
                }
                if (is_f) break;
            }
            LocalVar *lv = find_local(g, nm);
            if (lv && strcmp(lv->name, "this") != 0) {
                cap_add_var(cs, nm, lv->ty);
            } else if (!g->cur_is_static && has_own_or_super_field(g, g->internal_name, nm)) {
                cs->needs_this = true;
            }
            break;
        }
        case EXPR_THIS:
        case EXPR_SUPER:
            if (!target_cd && !g->cur_is_static) cs->needs_this = true;
            break;
        case EXPR_BINARY:
        case EXPR_ASSIGN:
            scan_caps_expr(g, e->u.bin.lhs, cs, target_cd);
            scan_caps_expr(g, e->u.bin.rhs, cs, target_cd);
            break;
        case EXPR_UNARY:
        case EXPR_POSTFIX:
            scan_caps_expr(g, e->u.un.sub, cs, target_cd);
            break;
        case EXPR_TERNARY:
            scan_caps_expr(g, e->u.tern.cond, cs, target_cd);
            scan_caps_expr(g, e->u.tern.then_e, cs, target_cd);
            scan_caps_expr(g, e->u.tern.else_e, cs, target_cd);
            break;
        case EXPR_MEMBER:
            if (strcmp(e->u.mem.field, "this") == 0 && !g->cur_is_static) cs->needs_this = true;
            scan_caps_expr(g, e->u.mem.obj, cs, target_cd);
            break;
        case EXPR_INDEX:
            scan_caps_expr(g, e->u.idx.arr, cs, target_cd);
            scan_caps_expr(g, e->u.idx.idx, cs, target_cd);
            break;
        case EXPR_CALL:
            if (e->u.call.callee->kind == EXPR_IDENT && !target_cd && !g->cur_is_static) {
                if (has_own_or_super_method(g, g->internal_name, e->u.call.callee->u.sval)) {
                    cs->needs_this = true;
                }
            }
            if (e->u.call.callee->kind == EXPR_IDENT && target_cd && !g->cur_is_static) {
                if (!has_own_or_super_method(g, target_cd->super_name ? resolve_class_name(g, target_cd->super_name) : "java/lang/Object", e->u.call.callee->u.sval) &&
                    has_own_or_super_method(g, g->internal_name, e->u.call.callee->u.sval)) {
                    cs->needs_this = true;
                }
            }
            scan_caps_expr(g, e->u.call.callee, cs, target_cd);
            for (int i = 0; i < e->u.call.nargs; i++) scan_caps_expr(g, e->u.call.args[i], cs, target_cd);
            break;
        case EXPR_NEW:
            scan_caps_expr(g, e->u.new_obj.outer_expr, cs, target_cd);
            for (int i = 0; i < e->u.new_obj.nargs; i++) scan_caps_expr(g, e->u.new_obj.args[i], cs, target_cd);
            break;
        case EXPR_NEW_ARRAY:
            for (int i = 0; i < e->u.new_arr.ndims && e->u.new_arr.dims; i++) {
                if (e->u.new_arr.dims[i]) scan_caps_expr(g, e->u.new_arr.dims[i], cs, target_cd);
            }
            scan_caps_expr(g, e->u.new_arr.init, cs, target_cd);
            break;
        case EXPR_ARRAY_INIT:
            for (int i = 0; i < e->u.arr_init.nelems; i++) scan_caps_expr(g, e->u.arr_init.elems[i], cs, target_cd);
            break;
        case EXPR_CAST:
            scan_caps_expr(g, e->u.cast.sub, cs, target_cd);
            break;
        case EXPR_INSTANCEOF:
            scan_caps_expr(g, e->u.inst.sub, cs, target_cd);
            if (e->u.inst.bind_var) cap_add_excluded(cs, e->u.inst.bind_var);
            break;
        case EXPR_SWITCH:
            scan_caps_expr(g, e->u.sw_expr.expr, cs, target_cd);
            for (int i = 0; i < e->u.sw_expr.ncases; i++) {
                for (int j = 0; j < e->u.sw_expr.cases[i].nstmts; j++) scan_caps_stmt(g, e->u.sw_expr.cases[i].stmts[j], cs, target_cd);
                scan_caps_expr(g, e->u.sw_expr.cases[i].arrow_expr, cs, target_cd);
            }
            break;
        case EXPR_LAMBDA: {
            int saved = cs->nexcluded;
            Param *ps = (Param *)e->u.lambda.params;
            for (int i = 0; i < e->u.lambda.nparams; i++) cap_add_excluded(cs, ps[i].name);
            scan_caps_stmt(g, e->u.lambda.body_stmt, cs, target_cd);
            scan_caps_expr(g, e->u.lambda.body_expr, cs, target_cd);
            cs->nexcluded = saved;
            break;
        }
        case EXPR_METHOD_REF:
            scan_caps_expr(g, e->u.mref.lhs, cs, target_cd);
            break;
        default: break;
    }
}

static void scan_caps_stmt(Codegen *g, Stmt *s, CapSet *cs, ClassDecl *target_cd) {
    if (!s) return;
    switch (s->kind) {
        case STMT_BLOCK: {
            int saved = cs->nexcluded;
            for (int i = 0; i < s->u.block.nstmts; i++) scan_caps_stmt(g, s->u.block.stmts[i], cs, target_cd);
            cs->nexcluded = saved;
            break;
        }
        case STMT_VAR:
            scan_caps_expr(g, s->u.var.init, cs, target_cd);
            cap_add_excluded(cs, s->u.var.name);
            break;
        case STMT_EXPR:
            scan_caps_expr(g, s->u.expr.expr, cs, target_cd);
            break;
        case STMT_IF:
            scan_caps_expr(g, s->u.if_s.cond, cs, target_cd);
            scan_caps_stmt(g, s->u.if_s.then_s, cs, target_cd);
            scan_caps_stmt(g, s->u.if_s.else_s, cs, target_cd);
            break;
        case STMT_WHILE:
        case STMT_DO:
            scan_caps_expr(g, s->u.while_s.cond, cs, target_cd);
            scan_caps_stmt(g, s->u.while_s.body, cs, target_cd);
            break;
        case STMT_FOR: {
            int saved = cs->nexcluded;
            scan_caps_stmt(g, s->u.for_s.init, cs, target_cd);
            scan_caps_expr(g, s->u.for_s.cond, cs, target_cd);
            scan_caps_expr(g, s->u.for_s.update, cs, target_cd);
            scan_caps_stmt(g, s->u.for_s.body, cs, target_cd);
            cs->nexcluded = saved;
            break;
        }
        case STMT_FOREACH: {
            int saved = cs->nexcluded;
            scan_caps_expr(g, s->u.foreach_s.iter, cs, target_cd);
            cap_add_excluded(cs, s->u.foreach_s.name);
            scan_caps_stmt(g, s->u.foreach_s.body, cs, target_cd);
            cs->nexcluded = saved;
            break;
        }
        case STMT_SWITCH:
            scan_caps_expr(g, s->u.switch_s.expr, cs, target_cd);
            for (int i = 0; i < s->u.switch_s.ncases; i++) {
                for (int j = 0; j < s->u.switch_s.cases[i].nstmts; j++) scan_caps_stmt(g, s->u.switch_s.cases[i].stmts[j], cs, target_cd);
                scan_caps_expr(g, s->u.switch_s.cases[i].arrow_expr, cs, target_cd);
            }
            break;
        case STMT_RETURN:
        case STMT_YIELD:
            scan_caps_expr(g, s->u.ret.expr, cs, target_cd);
            break;
        case STMT_TRY:
            for (int i = 0; i < s->u.try_s.nresources; i++) scan_caps_expr(g, s->u.try_s.resources[i].init, cs, target_cd);
            scan_caps_stmt(g, s->u.try_s.try_b, cs, target_cd);
            for (int i = 0; i < s->u.try_s.ncatches; i++) {
                int saved = cs->nexcluded;
                cap_add_excluded(cs, s->u.try_s.catches[i].var_name);
                scan_caps_stmt(g, s->u.try_s.catches[i].body, cs, target_cd);
                cs->nexcluded = saved;
            }
            scan_caps_stmt(g, s->u.try_s.finally_b, cs, target_cd);
            break;
        case STMT_ASSERT:
            scan_caps_expr(g, s->u.assert_s.cond, cs, target_cd);
            scan_caps_expr(g, s->u.assert_s.msg, cs, target_cd);
            break;
        case STMT_SYNCHRONIZED:
            scan_caps_expr(g, s->u.sync_s.lock, cs, target_cd);
            scan_caps_stmt(g, s->u.sync_s.body, cs, target_cd);
            break;
        default: break;
    }
}

/* Parse generic class type parameter names from JVM Signature e.g. "<T:Ljava/lang/Object;R:Ljava/lang/Object;>..." */
static int parse_sig_type_params(const char *sig, char names[][32], int max_tp) {
    if (!sig || sig[0] != '<') return 0;
    const char *p = sig + 1;
    int n = 0;
    while (*p && *p != '>' && n < max_tp) {
        const char *col = strchr(p, ':');
        if (!col) break;
        size_t nl = (size_t)(col - p);
        if (nl >= 32) nl = 31;
        memcpy(names[n], p, nl);
        names[n][nl] = '\0';
        n++;
        p = col;
        while (*p == ':') {
            p++;
            if (*p == ':') continue;
            if (*p == 'L' || *p == 'T' || *p == '[') {
                int depth = 0;
                while (*p) {
                    if (*p == '<') depth++;
                    else if (*p == '>') depth--;
                    else if (*p == ';' && depth == 0) { p++; break; }
                    p++;
                }
            }
        }
    }
    return n;
}

static Type *parse_sig_type(const char **pp, char tp_names[][32], Type **tp_args, int ntp) {
    const char *p = *pp;
    if (*p == 'T') {
        p++;
        const char *semi = strchr(p, ';');
        if (semi) {
            char nm[32];
            size_t l = (size_t)(semi - p); if (l >= 32) l = 31;
            memcpy(nm, p, l); nm[l] = '\0';
            *pp = semi + 1;
            for (int i = 0; i < ntp; i++) {
                if (strcmp(tp_names[i], nm) == 0 && tp_args[i]) return tp_args[i];
            }
            return make_class_type("java/lang/Object");
        }
    }
    if (*p == 'L') {
        p++;
        char cls[256]; int ci = 0;
        int depth = 0;
        while (*p && !(depth == 0 && *p == ';')) {
            if (*p == '<') depth++;
            else if (*p == '>') depth--;
            else if (depth == 0 && ci < 255) cls[ci++] = *p;
            p++;
        }
        if (*p == ';') p++;
        cls[ci] = '\0';
        *pp = p;
        return make_class_type(cls);
    }
    if (*p == '[') {
        int dims = 0;
        while (*p == '[') { dims++; p++; }
        *pp = p;
        Type *el = parse_sig_type(pp, tp_names, tp_args, ntp);
        return make_array_type(el, dims);
    }
    return parse_desc_type(pp);
}

static bool find_sam(Codegen *g, Type *iface_ty, char *out_mname, size_t msz,
                     char *out_erased_desc, size_t dsz,
                     Type **out_spec_ptys, int *out_np, Type **out_spec_ret) {
    const char *iname = (iface_ty && iface_ty->kind == TY_CLASS) ? iface_ty->name : NULL;
    if (!iname) return false;

    ClassDecl *cd = find_class_decl(g, iname, NULL);
    if (cd) {
        for (int i = 0; i < cd->nmethods; i++) {
            MethodDecl *m = &cd->methods[i];
            if (m->is_static || m->is_default || m->body != NULL) continue;
            snprintf(out_mname, msz, "%s", m->name);
            char buf[512] = "(";
            for (int k = 0; k < m->nparams && k < 32; k++) {
                Type *pt = resolve_type(g, m->params[k].ty);
                out_spec_ptys[k] = pt;
                char td[128]; type_to_descriptor(pt, td, sizeof(td));
                strncat(buf, td, sizeof(buf) - strlen(buf) - 1);
            }
            strncat(buf, ")", sizeof(buf) - strlen(buf) - 1);
            Type *rt = resolve_type(g, m->ret_ty);
            *out_spec_ret = rt;
            char rd[128]; type_to_descriptor(rt, rd, sizeof(rd));
            strncat(buf, rd, sizeof(buf) - strlen(buf) - 1);
            snprintf(out_erased_desc, dsz, "%s", buf);
            *out_np = m->nparams;
            return true;
        }
    }

    ExtClass *ec = load_ext_class(iname);
    if (ec) {
        for (int i = 0; i < ec->nmethods; i++) {
            ExtMember *em = &ec->methods[i];
            if (em->is_static || !em->is_abstract) continue;
            if ((strcmp(em->name, "equals") == 0 && strcmp(em->desc, "(Ljava/lang/Object;)Z") == 0) ||
                (strcmp(em->name, "hashCode") == 0 && strcmp(em->desc, "()I") == 0) ||
                (strcmp(em->name, "toString") == 0 && strcmp(em->desc, "()Ljava/lang/String;") == 0)) {
                continue;
            }
            snprintf(out_mname, msz, "%s", em->name);
            snprintf(out_erased_desc, dsz, "%s", em->desc);
            if (em->signature && ec->signature && iface_ty->ntype_args > 0) {
                char tp_names[16][32];
                int ntp = parse_sig_type_params(ec->signature, tp_names, 16);
                const char *sp = em->signature;
                if (*sp == '<') {
                    int d = 1; sp++;
                    while (*sp && d > 0) { if (*sp == '<') d++; else if (*sp == '>') d--; sp++; }
                }
                if (*sp == '(') {
                    sp++;
                    int np = 0;
                    while (*sp && *sp != ')' && np < 32) {
                        out_spec_ptys[np++] = parse_sig_type(&sp, tp_names, iface_ty->type_args, ntp < iface_ty->ntype_args ? ntp : iface_ty->ntype_args);
                    }
                    if (*sp == ')') sp++;
                    *out_np = np;
                    *out_spec_ret = parse_sig_type(&sp, tp_names, iface_ty->type_args, ntp < iface_ty->ntype_args ? ntp : iface_ty->ntype_args);
                    return true;
                }
            }
            *out_np = desc_param_types(em->desc, out_spec_ptys, 32);
            *out_spec_ret = desc_return_type(em->desc);
            return true;
        }
        for (int k = 0; k < ec->nifaces; k++) {
            Type sub_t = { TY_CLASS, ec->ifaces[k], NULL, 0, NULL, 0 };
            if (find_sam(g, &sub_t, out_mname, msz, out_erased_desc, dsz, out_spec_ptys, out_np, out_spec_ret)) return true;
        }
    }

    /* Fallback table for standard JDK functional interfaces */
    struct { const char *cls; const char *m; const char *desc; } std_sams[] = {
        {"java/lang/Runnable", "run", "()V"},
        {"java/util/concurrent/Callable", "call", "()Ljava/lang/Object;"},
        {"java/util/Comparator", "compare", "(Ljava/lang/Object;Ljava/lang/Object;)I"},
        {"java/util/function/Function", "apply", "(Ljava/lang/Object;)Ljava/lang/Object;"},
        {"java/util/function/UnaryOperator", "apply", "(Ljava/lang/Object;)Ljava/lang/Object;"},
        {"java/util/function/BiFunction", "apply", "(Ljava/lang/Object;Ljava/lang/Object;)Ljava/lang/Object;"},
        {"java/util/function/BinaryOperator", "apply", "(Ljava/lang/Object;Ljava/lang/Object;)Ljava/lang/Object;"},
        {"java/util/function/Predicate", "test", "(Ljava/lang/Object;)Z"},
        {"java/util/function/BiPredicate", "test", "(Ljava/lang/Object;Ljava/lang/Object;)Z"},
        {"java/util/function/Consumer", "accept", "(Ljava/lang/Object;)V"},
        {"java/util/function/BiConsumer", "accept", "(Ljava/lang/Object;Ljava/lang/Object;)V"},
        {"java/util/function/Supplier", "get", "()Ljava/lang/Object;"},
        {"java/util/function/IntUnaryOperator", "applyAsInt", "(I)I"},
        {"java/util/function/IntBinaryOperator", "applyAsInt", "(II)I"},
        {"java/util/function/IntPredicate", "test", "(I)Z"},
        {"java/util/function/IntConsumer", "accept", "(I)V"},
        {"java/util/function/IntSupplier", "getAsInt", "()I"},
        {"java/util/function/IntFunction", "apply", "(I)Ljava/lang/Object;"},
        {"java/util/function/ToIntFunction", "applyAsInt", "(Ljava/lang/Object;)I"},
        {NULL, NULL, NULL}
    };
    for (int i = 0; std_sams[i].cls; i++) {
        if (strcmp(iname, std_sams[i].cls) == 0) {
            snprintf(out_mname, msz, "%s", std_sams[i].m);
            snprintf(out_erased_desc, dsz, "%s", std_sams[i].desc);
            *out_np = desc_param_types(std_sams[i].desc, out_spec_ptys, 32);
            *out_spec_ret = desc_return_type(std_sams[i].desc);
            if (iface_ty->ntype_args > 0) {
                if (strcmp(iname, "java/util/function/Function") == 0 && iface_ty->ntype_args >= 2) {
                    out_spec_ptys[0] = iface_ty->type_args[0];
                    *out_spec_ret = iface_ty->type_args[1];
                } else if ((strcmp(iname, "java/util/function/Predicate") == 0 ||
                            strcmp(iname, "java/util/function/Consumer") == 0 ||
                            strcmp(iname, "java/util/function/ToIntFunction") == 0) && iface_ty->ntype_args >= 1) {
                    out_spec_ptys[0] = iface_ty->type_args[0];
                } else if (strcmp(iname, "java/util/Comparator") == 0 && iface_ty->ntype_args >= 1) {
                    out_spec_ptys[0] = iface_ty->type_args[0];
                    out_spec_ptys[1] = iface_ty->type_args[0];
                } else if ((strcmp(iname, "java/util/function/Supplier") == 0 ||
                            strcmp(iname, "java/util/concurrent/Callable") == 0 ||
                            strcmp(iname, "java/util/function/IntFunction") == 0) && iface_ty->ntype_args >= 1) {
                    *out_spec_ret = iface_ty->type_args[0];
                } else if (strcmp(iname, "java/util/function/UnaryOperator") == 0 && iface_ty->ntype_args >= 1) {
                    out_spec_ptys[0] = iface_ty->type_args[0];
                    *out_spec_ret = iface_ty->type_args[0];
                } else if (strcmp(iname, "java/util/function/BinaryOperator") == 0 && iface_ty->ntype_args >= 1) {
                    out_spec_ptys[0] = iface_ty->type_args[0];
                    out_spec_ptys[1] = iface_ty->type_args[0];
                    *out_spec_ret = iface_ty->type_args[0];
                } else if (strcmp(iname, "java/util/function/BiFunction") == 0 && iface_ty->ntype_args >= 3) {
                    out_spec_ptys[0] = iface_ty->type_args[0];
                    out_spec_ptys[1] = iface_ty->type_args[1];
                    *out_spec_ret = iface_ty->type_args[2];
                } else if ((strcmp(iname, "java/util/function/BiConsumer") == 0 ||
                            strcmp(iname, "java/util/function/BiPredicate") == 0) && iface_ty->ntype_args >= 2) {
                    out_spec_ptys[0] = iface_ty->type_args[0];
                    out_spec_ptys[1] = iface_ty->type_args[1];
                }
            }
            return true;
        }
    }
    return false;
}

static Type *emit_lambda(Codegen *g, Expr *e, bool need_val, Type *target_ty) {
    if (!target_ty || target_ty->kind != TY_CLASS) {
        compile_error(g->cu->filename, e->line, "cannot infer functional interface target type for lambda");
        return make_class_type("java/lang/Object");
    }
    char sam_name[128], sam_desc[512];
    Type *spec_ptys[32]; int sam_np = 0; Type *spec_ret = NULL;
    if (!find_sam(g, target_ty, sam_name, sizeof(sam_name), sam_desc, sizeof(sam_desc), spec_ptys, &sam_np, &spec_ret)) {
        compile_error(g->cu->filename, e->line, "target type %s is not a functional interface", target_ty->name);
        return target_ty;
    }

    Type *erased_ptys[32];
    int erased_np = desc_param_types(sam_desc, erased_ptys, 32);
    Type *erased_ret = desc_return_type(sam_desc);

    CapSet cs; memset(&cs, 0, sizeof(cs));
    Param *lparams = (Param *)e->u.lambda.params;
    for (int i = 0; i < e->u.lambda.nparams; i++) cap_add_excluded(&cs, lparams[i].name);
    scan_caps_stmt(g, e->u.lambda.body_stmt, &cs, NULL);
    scan_caps_expr(g, e->u.lambda.body_expr, &cs, NULL);

    char lname[512];
    snprintf(lname, sizeof(lname), "%s$Lambda$%d", G_CLS->name, ++g->lambda_counter);
    int lidx = g->cu->nclasses++;
    g->cu->classes = xrealloc(g->cu->classes, (size_t)(g->cu->nclasses) * sizeof(ClassDecl));
    ClassDecl *lcd = &g->cu->classes[lidx];
    memset(lcd, 0, sizeof(ClassDecl));
    lcd->name = xstrdup(lname);
    lcd->is_final = true;
    lcd->is_synthetic = true;
    lcd->super_name = xstrdup("java/lang/Object");
    lcd->interfaces = xmalloc(sizeof(char *));
    lcd->interfaces[0] = xstrdup(target_ty->name);
    lcd->ninterfaces = 1;
    lcd->line = e->line;

    int total_caps = cs.n + (cs.needs_this ? 1 : 0);
    if (total_caps > 0) {
        lcd->fields = xcalloc((size_t)total_caps, sizeof(FieldDecl));
        for (int i = 0; i < cs.n; i++) {
            char fn[128]; snprintf(fn, sizeof(fn), "val$%s", cs.names[i]);
            lcd->fields[lcd->nfields].name = xstrdup(fn);
            lcd->fields[lcd->nfields].ty = cs.tys[i];
            lcd->fields[lcd->nfields].is_private = true;
            lcd->fields[lcd->nfields].is_final = true;
            lcd->nfields++;
        }
        if (cs.needs_this) {
            lcd->fields[lcd->nfields].name = xstrdup("this$0");
            lcd->fields[lcd->nfields].ty = make_class_type(g->internal_name);
            lcd->fields[lcd->nfields].is_private = true;
            lcd->fields[lcd->nfields].is_final = true;
            lcd->nfields++;
        }
    }

    /* Synthesize <init>(caps...) */
    lcd->methods = xcalloc(2, sizeof(MethodDecl));
    MethodDecl *ctor = &lcd->methods[lcd->nmethods++];
    ctor->name = xstrdup("<init>");
    ctor->ret_ty = make_prim_type(TY_VOID);
    ctor->is_public = true;
    ctor->is_ctor = true;
    ctor->nparams = total_caps;
    if (total_caps > 0) {
        ctor->params = xcalloc((size_t)total_caps, sizeof(Param));
        Stmt *cblk = xcalloc(1, sizeof(Stmt)); cblk->kind = STMT_BLOCK;
        cblk->u.block.stmts = xcalloc((size_t)total_caps, sizeof(Stmt *));
        for (int i = 0; i < total_caps; i++) {
            char pn[128]; snprintf(pn, sizeof(pn), "c$%d", i);
            ctor->params[i].name = xstrdup(pn);
            ctor->params[i].ty = lcd->fields[i].ty;
            Expr *lhs = xcalloc(1, sizeof(Expr)); lhs->kind = EXPR_MEMBER;
            Expr *th = xcalloc(1, sizeof(Expr)); th->kind = EXPR_THIS;
            lhs->u.mem.obj = th; lhs->u.mem.field = xstrdup(lcd->fields[i].name);
            Expr *rhs = xcalloc(1, sizeof(Expr)); rhs->kind = EXPR_IDENT; rhs->u.sval = xstrdup(pn);
            Expr *as = xcalloc(1, sizeof(Expr)); as->kind = EXPR_ASSIGN; as->u.bin.op = TOK_EQ;
            as->u.bin.lhs = lhs; as->u.bin.rhs = rhs;
            Stmt *es = xcalloc(1, sizeof(Stmt)); es->kind = STMT_EXPR; es->u.expr.expr = as;
            cblk->u.block.stmts[cblk->u.block.nstmts++] = es;
        }
        ctor->body = cblk;
    } else {
        ctor->body = xcalloc(1, sizeof(Stmt)); ctor->body->kind = STMT_BLOCK;
    }

    /* Synthesize SAM method */
    MethodDecl *sam = &lcd->methods[lcd->nmethods++];
    sam->name = xstrdup(sam_name);
    sam->ret_ty = erased_ret;
    sam->is_public = true;
    sam->nparams = erased_np;
    sam->params = xcalloc((size_t)(erased_np ? erased_np : 1), sizeof(Param));
    Stmt *sblk = xcalloc(1, sizeof(Stmt)); sblk->kind = STMT_BLOCK;
    int scap = 4 + total_caps + erased_np;
    sblk->u.block.stmts = xcalloc((size_t)scap, sizeof(Stmt *));

    for (int i = 0; i < erased_np; i++) {
        const char *pname = (i < e->u.lambda.nparams) ? lparams[i].name : "p$unused";
        Type *desired = (i < e->u.lambda.nparams && lparams[i].ty) ? resolve_type(g, lparams[i].ty) : spec_ptys[i];
        if (!type_equals(erased_ptys[i], desired) && erased_ptys[i]->kind == TY_CLASS) {
            char raw_p[64]; snprintf(raw_p, sizeof(raw_p), "raw$%d", i);
            sam->params[i].name = xstrdup(raw_p);
            sam->params[i].ty = erased_ptys[i];
            Expr *rid = xcalloc(1, sizeof(Expr)); rid->kind = EXPR_IDENT; rid->u.sval = xstrdup(raw_p);
            Expr *cst = xcalloc(1, sizeof(Expr)); cst->kind = EXPR_CAST;
            cst->u.cast.cast_ty = desired; cst->u.cast.sub = rid;
            Stmt *vs = xcalloc(1, sizeof(Stmt)); vs->kind = STMT_VAR;
            vs->u.var.ty = desired; vs->u.var.name = xstrdup(pname); vs->u.var.init = cst;
            sblk->u.block.stmts[sblk->u.block.nstmts++] = vs;
        } else {
            sam->params[i].name = xstrdup(pname);
            sam->params[i].ty = erased_ptys[i];
        }
    }
    /* Preload captured local variables into local slots */
    for (int i = 0; i < cs.n; i++) {
        Expr *th = xcalloc(1, sizeof(Expr)); th->kind = EXPR_THIS;
        Expr *mem = xcalloc(1, sizeof(Expr)); mem->kind = EXPR_MEMBER;
        mem->u.mem.obj = th; mem->u.mem.field = xstrdup(lcd->fields[i].name);
        Stmt *vs = xcalloc(1, sizeof(Stmt)); vs->kind = STMT_VAR;
        vs->u.var.ty = cs.tys[i]; vs->u.var.name = xstrdup(cs.names[i]); vs->u.var.init = mem;
        sblk->u.block.stmts[sblk->u.block.nstmts++] = vs;
    }
    if (e->u.lambda.body_stmt) {
        sblk->u.block.stmts[sblk->u.block.nstmts++] = e->u.lambda.body_stmt;
    } else if (e->u.lambda.body_expr) {
        if (erased_ret->kind == TY_VOID) {
            Stmt *es = xcalloc(1, sizeof(Stmt)); es->kind = STMT_EXPR; es->u.expr.expr = e->u.lambda.body_expr;
            sblk->u.block.stmts[sblk->u.block.nstmts++] = es;
        } else {
            Stmt *rs = xcalloc(1, sizeof(Stmt)); rs->kind = STMT_RETURN; rs->u.ret.expr = e->u.lambda.body_expr;
            sblk->u.block.stmts[sblk->u.block.nstmts++] = rs;
        }
    }
    sam->body = sblk;

    /* Instantiate at call site */
    char l_iname[512];
    if (g->cu->package_name && g->cu->package_name[0]) {
        snprintf(l_iname, sizeof(l_iname), "%s/%s", g->cu->package_name, lname);
        for (char *p = l_iname; *p; p++) if (*p == '.') *p = '/';
    } else {
        snprintf(l_iname, sizeof(l_iname), "%s", lname);
    }

    buf_u1(&g->code, OP_NEW);
    buf_u2(&g->code, cp_class(&g->cp, l_iname));
    if (need_val) buf_u1(&g->code, OP_DUP);

    char cdesc[512] = "(";
    for (int i = 0; i < cs.n; i++) {
        LocalVar *lv = find_local(g, cs.names[i]);
        emit_load(g, lv->ty, lv->slot);
        char td[128]; type_to_descriptor(lv->ty, td, sizeof(td));
        strncat(cdesc, td, sizeof(cdesc) - strlen(cdesc) - 1);
    }
    if (cs.needs_this) {
        buf_u1(&g->code, OP_ALOAD_0);
        char td[256]; type_to_descriptor(make_class_type(g->internal_name), td, sizeof(td));
        strncat(cdesc, td, sizeof(cdesc) - strlen(cdesc) - 1);
    }
    strncat(cdesc, ")V", sizeof(cdesc) - strlen(cdesc) - 1);
    buf_u1(&g->code, OP_INVOKESPECIAL);
    buf_u2(&g->code, cp_ref(&g->cp, CP_METHODREF, l_iname, "<init>", cdesc));
    return target_ty;
}

static Type *emit_method_ref(Codegen *g, Expr *e, bool need_val, Type *target_ty) {
    if (!target_ty || target_ty->kind != TY_CLASS) {
        compile_error(g->cu->filename, e->line, "cannot infer functional interface target type for method reference");
        return make_class_type("java/lang/Object");
    }
    char sam_name[128], sam_desc[512];
    Type *spec_ptys[32]; int sam_np = 0; Type *spec_ret = NULL;
    if (!find_sam(g, target_ty, sam_name, sizeof(sam_name), sam_desc, sizeof(sam_desc), spec_ptys, &sam_np, &spec_ret)) {
        compile_error(g->cu->filename, e->line, "target type %s is not a functional interface", target_ty->name);
        return target_ty;
    }
    Type *erased_ptys[32];
    int erased_np = desc_param_types(sam_desc, erased_ptys, 32);
    Type *erased_ret = desc_return_type(sam_desc);

    /* Build synthetic lambda body AST delegating to the referenced method/constructor */
    Expr *body_expr = NULL;
    Type *recv_cap_ty = NULL;
    char *cls_name = NULL;
    bool is_bound_expr = false;
    bool capture_outer_this = false;

    if (e->u.mref.arr_ty) {
        /* Type[]::new */
        Expr *dim = xcalloc(1, sizeof(Expr)); dim->kind = EXPR_IDENT; dim->u.sval = xstrdup("p$0");
        Expr *na = xcalloc(1, sizeof(Expr)); na->kind = EXPR_NEW_ARRAY; na->line = e->line;
        na->u.new_arr.elem_ty = e->u.mref.arr_ty->kind == TY_ARRAY ? e->u.mref.arr_ty->elem : e->u.mref.arr_ty;
        na->u.new_arr.ndims = e->u.mref.arr_ty->kind == TY_ARRAY ? e->u.mref.arr_ty->dims : 1;
        na->u.new_arr.dims = xmalloc(sizeof(Expr *));
        na->u.new_arr.dims[0] = dim;
        body_expr = na;
    } else {
        cls_name = try_resolve_static_class_expr(g, e->u.mref.lhs);
        if (strcmp(e->u.mref.method_name, "new") == 0) {
            if (!cls_name) cls_name = resolve_class_name(g, "java/lang/Object");
            Expr *nw = xcalloc(1, sizeof(Expr)); nw->kind = EXPR_NEW; nw->line = e->line;
            nw->u.new_obj.new_ty = make_class_type(cls_name);
            nw->u.new_obj.anon_class_idx = -1;
            nw->u.new_obj.nargs = sam_np;
            nw->u.new_obj.args = xcalloc((size_t)(sam_np ? sam_np : 1), sizeof(Expr *));
            for (int i = 0; i < sam_np; i++) {
                Expr *pid = xcalloc(1, sizeof(Expr)); pid->kind = EXPR_IDENT;
                char pn[32]; snprintf(pn, sizeof(pn), "p$%d", i); pid->u.sval = xstrdup(pn);
                nw->u.new_obj.args[i] = pid;
            }
            body_expr = nw;
        } else if (cls_name) {
            /* Class::staticMethod or Class::instanceMethod */
            bool is_stat = false;
            char dummy_d[256];
            bool found_stat = lookup_method(g, cls_name, e->u.mref.method_name, spec_ptys, sam_np, dummy_d, sizeof(dummy_d), &is_stat, NULL, NULL);
            if (found_stat && is_stat) {
                Expr *cid = xcalloc(1, sizeof(Expr)); cid->kind = EXPR_IDENT; cid->u.sval = xstrdup(cls_name);
                Expr *mem = xcalloc(1, sizeof(Expr)); mem->kind = EXPR_MEMBER;
                mem->u.mem.obj = cid; mem->u.mem.field = xstrdup(e->u.mref.method_name);
                Expr *call = xcalloc(1, sizeof(Expr)); call->kind = EXPR_CALL; call->line = e->line;
                call->u.call.callee = mem; call->u.call.nargs = sam_np;
                call->u.call.args = xcalloc((size_t)(sam_np ? sam_np : 1), sizeof(Expr *));
                for (int i = 0; i < sam_np; i++) {
                    Expr *pid = xcalloc(1, sizeof(Expr)); pid->kind = EXPR_IDENT;
                    char pn[32]; snprintf(pn, sizeof(pn), "p$%d", i); pid->u.sval = xstrdup(pn);
                    call->u.call.args[i] = pid;
                }
                body_expr = call;
            } else if (sam_np >= 1) {
                /* Unbound instance method: p$0.method(p$1, ...) */
                Expr *recv = xcalloc(1, sizeof(Expr)); recv->kind = EXPR_IDENT; recv->u.sval = xstrdup("p$0");
                Expr *cast_recv = xcalloc(1, sizeof(Expr)); cast_recv->kind = EXPR_CAST;
                cast_recv->u.cast.cast_ty = make_class_type(cls_name); cast_recv->u.cast.sub = recv;
                Expr *mem = xcalloc(1, sizeof(Expr)); mem->kind = EXPR_MEMBER;
                mem->u.mem.obj = cast_recv; mem->u.mem.field = xstrdup(e->u.mref.method_name);
                Expr *call = xcalloc(1, sizeof(Expr)); call->kind = EXPR_CALL; call->line = e->line;
                call->u.call.callee = mem; call->u.call.nargs = sam_np - 1;
                call->u.call.args = xcalloc((size_t)(sam_np > 1 ? sam_np - 1 : 1), sizeof(Expr *));
                for (int i = 1; i < sam_np; i++) {
                    Expr *pid = xcalloc(1, sizeof(Expr)); pid->kind = EXPR_IDENT;
                    char pn[32]; snprintf(pn, sizeof(pn), "p$%d", i); pid->u.sval = xstrdup(pn);
                    call->u.call.args[i - 1] = pid;
                }
                body_expr = call;
            }
        } else {
            /* Bound instance method: expr::method */
            if (e->u.mref.lhs->kind == EXPR_THIS || e->u.mref.lhs->kind == EXPR_SUPER) {
                capture_outer_this = true;
                recv_cap_ty = make_class_type(g->internal_name);
            } else {
                is_bound_expr = true;
                recv_cap_ty = emit_expr(g, e->u.mref.lhs, true);
            }
            Expr *recv = xcalloc(1, sizeof(Expr)); recv->kind = EXPR_IDENT; recv->u.sval = xstrdup(capture_outer_this ? "this$0" : "val$recv");
            Expr *mem = xcalloc(1, sizeof(Expr)); mem->kind = EXPR_MEMBER;
            mem->u.mem.obj = recv; mem->u.mem.field = xstrdup(e->u.mref.method_name);
            Expr *call = xcalloc(1, sizeof(Expr)); call->kind = EXPR_CALL; call->line = e->line;
            call->u.call.callee = mem; call->u.call.nargs = sam_np;
            call->u.call.args = xcalloc((size_t)(sam_np ? sam_np : 1), sizeof(Expr *));
            for (int i = 0; i < sam_np; i++) {
                Expr *pid = xcalloc(1, sizeof(Expr)); pid->kind = EXPR_IDENT;
                char pn[32]; snprintf(pn, sizeof(pn), "p$%d", i); pid->u.sval = xstrdup(pn);
                call->u.call.args[i] = pid;
            }
            body_expr = call;
        }
    }

    char lname[512];
    snprintf(lname, sizeof(lname), "%s$Lambda$%d", G_CLS->name, ++g->lambda_counter);
    int lidx = g->cu->nclasses++;
    g->cu->classes = xrealloc(g->cu->classes, (size_t)(g->cu->nclasses) * sizeof(ClassDecl));
    ClassDecl *lcd = &g->cu->classes[lidx];
    memset(lcd, 0, sizeof(ClassDecl));
    lcd->name = xstrdup(lname);
    lcd->is_final = true;
    lcd->is_synthetic = true;
    lcd->super_name = xstrdup("java/lang/Object");
    lcd->interfaces = xmalloc(sizeof(char *));
    lcd->interfaces[0] = xstrdup(target_ty->name);
    lcd->ninterfaces = 1;
    lcd->line = e->line;

    bool has_recv = (is_bound_expr || capture_outer_this);
    if (has_recv) {
        lcd->fields = xcalloc(1, sizeof(FieldDecl));
        lcd->fields[0].name = xstrdup(capture_outer_this ? "this$0" : "val$recv");
        lcd->fields[0].ty = recv_cap_ty;
        lcd->fields[0].is_private = true;
        lcd->fields[0].is_final = true;
        lcd->nfields = 1;
    }

    lcd->methods = xcalloc(2, sizeof(MethodDecl));
    MethodDecl *ctor = &lcd->methods[lcd->nmethods++];
    ctor->name = xstrdup("<init>");
    ctor->ret_ty = make_prim_type(TY_VOID);
    ctor->is_public = true;
    ctor->is_ctor = true;
    ctor->nparams = has_recv ? 1 : 0;
    if (has_recv) {
        ctor->params = xcalloc(1, sizeof(Param));
        ctor->params[0].name = xstrdup("r$0");
        ctor->params[0].ty = recv_cap_ty;
        Stmt *cblk = xcalloc(1, sizeof(Stmt)); cblk->kind = STMT_BLOCK;
        cblk->u.block.stmts = xcalloc(1, sizeof(Stmt *));
        Expr *th = xcalloc(1, sizeof(Expr)); th->kind = EXPR_THIS;
        Expr *lhs = xcalloc(1, sizeof(Expr)); lhs->kind = EXPR_MEMBER;
        lhs->u.mem.obj = th; lhs->u.mem.field = xstrdup(lcd->fields[0].name);
        Expr *rhs = xcalloc(1, sizeof(Expr)); rhs->kind = EXPR_IDENT; rhs->u.sval = xstrdup("r$0");
        Expr *as = xcalloc(1, sizeof(Expr)); as->kind = EXPR_ASSIGN; as->u.bin.op = TOK_EQ;
        as->u.bin.lhs = lhs; as->u.bin.rhs = rhs;
        Stmt *es = xcalloc(1, sizeof(Stmt)); es->kind = STMT_EXPR; es->u.expr.expr = as;
        cblk->u.block.stmts[0] = es; cblk->u.block.nstmts = 1;
        ctor->body = cblk;
    } else {
        ctor->body = xcalloc(1, sizeof(Stmt)); ctor->body->kind = STMT_BLOCK;
    }

    MethodDecl *sam = &lcd->methods[lcd->nmethods++];
    sam->name = xstrdup(sam_name);
    sam->ret_ty = erased_ret;
    sam->is_public = true;
    sam->nparams = erased_np;
    sam->params = xcalloc((size_t)(erased_np ? erased_np : 1), sizeof(Param));
    Stmt *sblk = xcalloc(1, sizeof(Stmt)); sblk->kind = STMT_BLOCK;
    sblk->u.block.stmts = xcalloc((size_t)(erased_np + 3), sizeof(Stmt *));
    for (int i = 0; i < erased_np; i++) {
        char pn[32]; snprintf(pn, sizeof(pn), "p$%d", i);
        if (!type_equals(erased_ptys[i], spec_ptys[i]) && erased_ptys[i]->kind == TY_CLASS) {
            char rp[32]; snprintf(rp, sizeof(rp), "raw$%d", i);
            sam->params[i].name = xstrdup(rp); sam->params[i].ty = erased_ptys[i];
            Expr *rid = xcalloc(1, sizeof(Expr)); rid->kind = EXPR_IDENT; rid->u.sval = xstrdup(rp);
            Expr *cst = xcalloc(1, sizeof(Expr)); cst->kind = EXPR_CAST;
            cst->u.cast.cast_ty = spec_ptys[i]; cst->u.cast.sub = rid;
            Stmt *vs = xcalloc(1, sizeof(Stmt)); vs->kind = STMT_VAR;
            vs->u.var.ty = spec_ptys[i]; vs->u.var.name = xstrdup(pn); vs->u.var.init = cst;
            sblk->u.block.stmts[sblk->u.block.nstmts++] = vs;
        } else {
            sam->params[i].name = xstrdup(pn); sam->params[i].ty = erased_ptys[i];
        }
    }
    if (has_recv) {
        Expr *th = xcalloc(1, sizeof(Expr)); th->kind = EXPR_THIS;
        Expr *mem = xcalloc(1, sizeof(Expr)); mem->kind = EXPR_MEMBER;
        mem->u.mem.obj = th; mem->u.mem.field = xstrdup(lcd->fields[0].name);
        Stmt *vs = xcalloc(1, sizeof(Stmt)); vs->kind = STMT_VAR;
        vs->u.var.ty = recv_cap_ty; vs->u.var.name = xstrdup(lcd->fields[0].name); vs->u.var.init = mem;
        sblk->u.block.stmts[sblk->u.block.nstmts++] = vs;
    }
    if (erased_ret->kind == TY_VOID) {
        Stmt *es = xcalloc(1, sizeof(Stmt)); es->kind = STMT_EXPR; es->u.expr.expr = body_expr;
        sblk->u.block.stmts[sblk->u.block.nstmts++] = es;
    } else {
        Stmt *rs = xcalloc(1, sizeof(Stmt)); rs->kind = STMT_RETURN; rs->u.ret.expr = body_expr;
        sblk->u.block.stmts[sblk->u.block.nstmts++] = rs;
    }
    sam->body = sblk;

    char l_iname[512];
    if (g->cu->package_name && g->cu->package_name[0]) {
        snprintf(l_iname, sizeof(l_iname), "%s/%s", g->cu->package_name, lname);
        for (char *p = l_iname; *p; p++) if (*p == '.') *p = '/';
    } else {
        snprintf(l_iname, sizeof(l_iname), "%s", lname);
    }

    if (is_bound_expr) {
        char rtmp[32]; snprintf(rtmp, sizeof(rtmp), "$mref%d", g->tmp_counter++);
        int rslot = add_local(g, rtmp, recv_cap_ty);
        emit_store(g, recv_cap_ty, rslot);
        buf_u1(&g->code, OP_NEW);
        buf_u2(&g->code, cp_class(&g->cp, l_iname));
        if (need_val) buf_u1(&g->code, OP_DUP);
        emit_load(g, recv_cap_ty, rslot);
        char cdesc[256];
        char rtd[128]; type_to_descriptor(recv_cap_ty, rtd, sizeof(rtd));
        snprintf(cdesc, sizeof(cdesc), "(%s)V", rtd);
        buf_u1(&g->code, OP_INVOKESPECIAL);
        buf_u2(&g->code, cp_ref(&g->cp, CP_METHODREF, l_iname, "<init>", cdesc));
    } else {
        buf_u1(&g->code, OP_NEW);
        buf_u2(&g->code, cp_class(&g->cp, l_iname));
        if (need_val) buf_u1(&g->code, OP_DUP);
        if (capture_outer_this) {
            buf_u1(&g->code, OP_ALOAD_0);
            char cdesc[256];
            char rtd[128]; type_to_descriptor(recv_cap_ty, rtd, sizeof(rtd));
            snprintf(cdesc, sizeof(cdesc), "(%s)V", rtd);
            buf_u1(&g->code, OP_INVOKESPECIAL);
            buf_u2(&g->code, cp_ref(&g->cp, CP_METHODREF, l_iname, "<init>", cdesc));
        } else {
            buf_u1(&g->code, OP_INVOKESPECIAL);
            buf_u2(&g->code, cp_ref(&g->cp, CP_METHODREF, l_iname, "<init>", "()V"));
        }
    }
    return target_ty;
}

static Type *emit_expr(Codegen *g, Expr *e, bool need_val) {
    return emit_expr_typed(g, e, need_val, NULL);
}

static Type *emit_expr_typed(Codegen *g, Expr *e, bool need_val, Type *target_ty) {
    if (!e) return make_prim_type(TY_VOID);
    record_line(g, e->line);

    switch (e->kind) {
        case EXPR_INT:
        case EXPR_CHAR:
        case EXPR_BOOL: {
            if (need_val) emit_iconst(g, (int32_t)e->u.ival);
            return make_prim_type(e->kind == EXPR_CHAR ? TY_CHAR : e->kind == EXPR_BOOL ? TY_BOOLEAN : TY_INT);
        }
        case EXPR_LONG: {
            if (need_val) {
                if (e->u.ival == 0) buf_u1(&g->code, OP_LCONST_0);
                else if (e->u.ival == 1) buf_u1(&g->code, OP_LCONST_1);
                else { buf_u1(&g->code, OP_LDC2_W); buf_u2(&g->code, cp_long(&g->cp, e->u.ival)); }
            }
            return make_prim_type(TY_LONG);
        }
        case EXPR_FLOAT: {
            if (need_val) {
                float f = (float)e->u.dval;
                if (f == 0.0f) buf_u1(&g->code, OP_FCONST_0);
                else if (f == 1.0f) buf_u1(&g->code, OP_FCONST_1);
                else if (f == 2.0f) buf_u1(&g->code, OP_FCONST_2);
                else {
                    uint16_t idx = cp_float(&g->cp, f);
                    if (idx < 256) { buf_u1(&g->code, OP_LDC); buf_u1(&g->code, (uint8_t)idx); }
                    else { buf_u1(&g->code, OP_LDC_W); buf_u2(&g->code, idx); }
                }
            }
            return make_prim_type(TY_FLOAT);
        }
        case EXPR_DOUBLE: {
            if (need_val) {
                if (e->u.dval == 0.0) buf_u1(&g->code, OP_DCONST_0);
                else if (e->u.dval == 1.0) buf_u1(&g->code, OP_DCONST_1);
                else { buf_u1(&g->code, OP_LDC2_W); buf_u2(&g->code, cp_double(&g->cp, e->u.dval)); }
            }
            return make_prim_type(TY_DOUBLE);
        }
        case EXPR_STRING: {
            if (need_val) {
                uint16_t idx = cp_string(&g->cp, e->u.sval);
                if (idx < 256) { buf_u1(&g->code, OP_LDC); buf_u1(&g->code, (uint8_t)idx); }
                else { buf_u1(&g->code, OP_LDC_W); buf_u2(&g->code, idx); }
            }
            return make_class_type("java/lang/String");
        }
        case EXPR_NULL: {
            if (need_val) buf_u1(&g->code, OP_ACONST_NULL);
            return make_prim_type(TY_NULL);
        }
        case EXPR_THIS:
        case EXPR_SUPER: {
            if (need_val) buf_u1(&g->code, OP_ALOAD_0);
            return make_class_type(e->kind == EXPR_THIS ? g->internal_name : g->super_internal);
        }
        case EXPR_IDENT: {
            LocalVar *lv = find_local(g, e->u.sval);
            if (lv) {
                if (need_val) emit_load(g, lv->ty, lv->slot);
                return lv->ty;
            }
            Type *fty = NULL; bool fstatic = false;
            FieldDecl *fd = find_field(g, g->internal_name, e->u.sval, &fty, &fstatic);
            if (fd) {
                char fdesc[128]; type_to_descriptor(fty, fdesc, sizeof(fdesc));
                if (need_val) {
                    if (!fstatic) buf_u1(&g->code, OP_ALOAD_0);
                    buf_u1(&g->code, fstatic ? OP_GETSTATIC : OP_GETFIELD);
                    buf_u2(&g->code, cp_ref(&g->cp, CP_FIELDREF, g->internal_name, fd->name, fdesc));
                }
                return fty;
            }
            /* Check enclosing outer classes via this$0 chain */
            {
                const char *cur = g->internal_name;
                int hops = 0;
                for (int d = 0; d < 8; d++) {
                    Type *t0 = NULL;
                    if (!find_field(g, cur, "this$0", &t0, NULL) || !t0 || t0->kind != TY_CLASS) break;
                    hops++;
                    Type *ofty = NULL; bool ofstat = false;
                    FieldDecl *ofd = find_field(g, t0->name, e->u.sval, &ofty, &ofstat);
                    if (ofd) {
                        char fdesc[128]; type_to_descriptor(ofty, fdesc, sizeof(fdesc));
                        if (need_val) {
                            if (!ofstat) {
                                buf_u1(&g->code, OP_ALOAD_0);
                                const char *c2 = g->internal_name;
                                for (int h = 0; h < hops; h++) {
                                    Type *tt = NULL; find_field(g, c2, "this$0", &tt, NULL);
                                    char td[256]; type_to_descriptor(tt, td, sizeof(td));
                                    buf_u1(&g->code, OP_GETFIELD);
                                    buf_u2(&g->code, cp_ref(&g->cp, CP_FIELDREF, c2, "this$0", td));
                                    c2 = tt->name;
                                }
                            }
                            buf_u1(&g->code, ofstat ? OP_GETSTATIC : OP_GETFIELD);
                            buf_u2(&g->code, cp_ref(&g->cp, CP_FIELDREF, t0->name, ofd->name, fdesc));
                        }
                        return ofty;
                    }
                    cur = t0->name;
                }
            }
            compile_error(g->cu->filename, e->line, "cannot find symbol: %s", e->u.sval);
            return make_prim_type(TY_INT);
        }
        case EXPR_MEMBER: {
            if (strcmp(e->u.mem.field, "this") == 0 && e->u.mem.obj->kind == EXPR_IDENT) {
                char *target_outer = resolve_class_name(g, e->u.mem.obj->u.sval);
                if (strcmp(target_outer, g->internal_name) == 0) {
                    if (need_val) buf_u1(&g->code, OP_ALOAD_0);
                    return make_class_type(g->internal_name);
                }
                char out_c[512];
                if (emit_outer_chain_for_class(g, target_outer, out_c, sizeof(out_c)) > 0) {
                    if (!need_val) buf_u1(&g->code, OP_POP);
                    return make_class_type(out_c);
                }
            }
            {
                char *sc = try_resolve_static_class_expr(g, e->u.mem.obj);
                if (sc) {
                    Type *sfty = NULL; bool sfstat = false;
                    FieldDecl *sfd = find_field(g, sc, e->u.mem.field, &sfty, &sfstat);
                    if (sfd && sfstat) {
                        char sfdesc[128]; type_to_descriptor(sfty, sfdesc, sizeof(sfdesc));
                        if (need_val) {
                            buf_u1(&g->code, OP_GETSTATIC);
                            buf_u2(&g->code, cp_ref(&g->cp, CP_FIELDREF, sc, sfd->name, sfdesc));
                        }
                        free(sc);
                        return sfty;
                    }
                    free(sc);
                }
            }
            /* Outer.Nested.FIELD (e.g. R.layout.main, R.id.button): static field of nested class Outer$Nested */
            if (e->u.mem.obj->kind == EXPR_MEMBER && e->u.mem.obj->u.mem.obj->kind == EXPR_IDENT) {
                Expr *outer = e->u.mem.obj->u.mem.obj;
                if (!find_local(g, outer->u.sval) && !find_field(g, g->internal_name, outer->u.sval, NULL, NULL)) {
                    char *oc = resolve_class_name(g, outer->u.sval);
                    char nested[512];
                    snprintf(nested, sizeof(nested), "%s$%s", oc, e->u.mem.obj->u.mem.field);
                    Type *nfty = NULL; bool nfstatic = false;
                    FieldDecl *nfd = find_field(g, nested, e->u.mem.field, &nfty, &nfstatic);
                    if (nfd && nfstatic) {
                        char nfdesc[128]; type_to_descriptor(nfty, nfdesc, sizeof(nfdesc));
                        if (need_val) {
                            buf_u1(&g->code, OP_GETSTATIC);
                            buf_u2(&g->code, cp_ref(&g->cp, CP_FIELDREF, nested, nfd->name, nfdesc));
                        }
                        return nfty;
                    }
                }
            }
            if (e->u.mem.obj->kind == EXPR_IDENT && !find_local(g, e->u.mem.obj->u.sval) &&
                !find_field(g, g->internal_name, e->u.mem.obj->u.sval, NULL, NULL)) {
                char *cname = resolve_class_name(g, e->u.mem.obj->u.sval);
                if (strcmp(cname, "java/lang/System") == 0) {
                    if (strcmp(e->u.mem.field, "out") == 0 || strcmp(e->u.mem.field, "err") == 0) {
                        if (need_val) {
                            buf_u1(&g->code, OP_GETSTATIC);
                            buf_u2(&g->code, cp_ref(&g->cp, CP_FIELDREF, "java/lang/System", e->u.mem.field, "Ljava/io/PrintStream;"));
                        }
                        return make_class_type("java/io/PrintStream");
                    }
                    if (strcmp(e->u.mem.field, "in") == 0) {
                        if (need_val) {
                            buf_u1(&g->code, OP_GETSTATIC);
                            buf_u2(&g->code, cp_ref(&g->cp, CP_FIELDREF, "java/lang/System", "in", "Ljava/io/InputStream;"));
                        }
                        return make_class_type("java/io/InputStream");
                    }
                }
                if (strcmp(cname, "java/lang/Math") == 0) {
                    if (strcmp(e->u.mem.field, "PI") == 0) {
                        if (need_val) { buf_u1(&g->code, OP_LDC2_W); buf_u2(&g->code, cp_double(&g->cp, 3.141592653589793)); }
                        return make_prim_type(TY_DOUBLE);
                    }
                    if (strcmp(e->u.mem.field, "E") == 0) {
                        if (need_val) { buf_u1(&g->code, OP_LDC2_W); buf_u2(&g->code, cp_double(&g->cp, 2.718281828459045)); }
                        return make_prim_type(TY_DOUBLE);
                    }
                }
                Type *fty = NULL;
                FieldDecl *fd = find_field(g, cname, e->u.mem.field, &fty, NULL);
                if (fd) {
                    char fdesc[128]; type_to_descriptor(fty, fdesc, sizeof(fdesc));
                    if (need_val) {
                        buf_u1(&g->code, OP_GETSTATIC);
                        buf_u2(&g->code, cp_ref(&g->cp, CP_FIELDREF, cname, fd->name, fdesc));
                    }
                    return fty;
                }
            }
            Type *oty = emit_expr(g, e->u.mem.obj, true);
            if (oty->kind == TY_ARRAY && strcmp(e->u.mem.field, "length") == 0) {
                buf_u1(&g->code, OP_ARRAYLENGTH);
                if (!need_val) buf_u1(&g->code, OP_POP);
                return make_prim_type(TY_INT);
            }
            const char *oname = (oty && oty->kind == TY_CLASS && oty->name) ? oty->name : "java/lang/Object";
            Type *fty = make_class_type("java/lang/Object");
            find_field(g, oname, e->u.mem.field, &fty, NULL);
            char fdesc[128]; type_to_descriptor(fty, fdesc, sizeof(fdesc));
            buf_u1(&g->code, OP_GETFIELD);
            buf_u2(&g->code, cp_ref(&g->cp, CP_FIELDREF, oname, e->u.mem.field, fdesc));
            if (!need_val) emit_pop(g, fty);
            return fty;
        }
        case EXPR_INDEX: {
            Type *aty = emit_expr(g, e->u.idx.arr, true);
            Type *ity = emit_expr(g, e->u.idx.idx, true);
            emit_convert(g, ity, make_prim_type(TY_INT));
            Type *elem_ty = (aty->kind == TY_ARRAY) ?
                (aty->dims > 1 ? make_array_type(aty->elem, aty->dims - 1) : aty->elem) :
                make_prim_type(TY_INT);
            emit_array_load_op(g, elem_ty);
            if (!need_val) emit_pop(g, elem_ty);
            return elem_ty;
        }
        case EXPR_CALL: {
            Expr *callee = e->u.call.callee;
            const char *mname = NULL;
            char *target_cls = NULL;
            bool is_static_call = false;
            bool is_special = false;

            /* Java 25 IO.println / println shorthand -> System.out.println */
            if ((callee->kind == EXPR_IDENT && (strcmp(callee->u.sval, "println") == 0 || strcmp(callee->u.sval, "print") == 0)) ||
                (callee->kind == EXPR_MEMBER && callee->u.mem.obj->kind == EXPR_IDENT &&
                 strcmp(callee->u.mem.obj->u.sval, "IO") == 0 &&
                 (strcmp(callee->u.mem.field, "println") == 0 || strcmp(callee->u.mem.field, "print") == 0))) {
                mname = (callee->kind == EXPR_IDENT) ? callee->u.sval : callee->u.mem.field;
                buf_u1(&g->code, OP_GETSTATIC);
                buf_u2(&g->code, cp_ref(&g->cp, CP_FIELDREF, "java/lang/System", "out", "Ljava/io/PrintStream;"));
                target_cls = "java/io/PrintStream";
                is_static_call = false;
            } else if (callee->kind == EXPR_IDENT) {
                mname = callee->u.sval;
                target_cls = g->internal_name;
                for (int i = 0; i < G_CLS->nmethods; i++) {
                    if (strcmp(G_CLS->methods[i].name, mname) == 0 && G_CLS->methods[i].is_static) {
                        is_static_call = true;
                        break;
                    }
                }
                if (!is_static_call && !has_own_or_super_method(g, g->internal_name, mname)) {
                    /* Check enclosing outer classes via this$0 */
                    const char *cur = g->internal_name;
                    int hops = 0;
                    for (int d = 0; d < 8; d++) {
                        Type *t0 = NULL;
                        if (!find_field(g, cur, "this$0", &t0, NULL) || !t0 || t0->kind != TY_CLASS) break;
                        hops++;
                        if (has_own_or_super_method(g, t0->name, mname)) {
                            ClassDecl *ocd = find_class_decl(g, t0->name, NULL);
                            if (ocd) {
                                for (int i = 0; i < ocd->nmethods; i++) {
                                    if (strcmp(ocd->methods[i].name, mname) == 0 && ocd->methods[i].is_static) {
                                        is_static_call = true; break;
                                    }
                                }
                            }
                            if (!is_static_call) {
                                buf_u1(&g->code, OP_ALOAD_0);
                                const char *c2 = g->internal_name;
                                for (int h = 0; h < hops; h++) {
                                    Type *tt = NULL; find_field(g, c2, "this$0", &tt, NULL);
                                    char td[256]; type_to_descriptor(tt, td, sizeof(td));
                                    buf_u1(&g->code, OP_GETFIELD);
                                    buf_u2(&g->code, cp_ref(&g->cp, CP_FIELDREF, c2, "this$0", td));
                                    c2 = tt->name;
                                }
                            }
                            target_cls = t0->name;
                            goto call_target_ready;
                        }
                        cur = t0->name;
                    }
                }
                if (!is_static_call) buf_u1(&g->code, OP_ALOAD_0);
                call_target_ready:;
            } else if (callee->kind == EXPR_MEMBER) {
                mname = callee->u.mem.field;
                Expr *obj = callee->u.mem.obj;
                char *sc = try_resolve_static_class_expr(g, obj);
                if (sc) {
                    target_cls = sc;
                    is_static_call = true;
                } else {
                    if (obj->kind == EXPR_SUPER) is_special = true;
                    Type *oty = emit_expr(g, obj, true);
                    target_cls = (oty && oty->kind == TY_CLASS && oty->name) ? oty->name : "java/lang/Object";
                }
            } else if (callee->kind == EXPR_SUPER) {
                mname = "<init>";
                target_cls = g->super_internal;
                is_special = true;
                buf_u1(&g->code, OP_ALOAD_0);
            } else if (callee->kind == EXPR_THIS) {
                mname = "<init>";
                target_cls = g->internal_name;
                is_special = true;
                buf_u1(&g->code, OP_ALOAD_0);
            } else {
                compile_error(g->cu->filename, e->line, "invalid method call");
                return make_prim_type(TY_VOID);
            }

            Type *arg_tys[32];
            int nargs = e->u.call.nargs;
            Type *cand_ptys[32];
            memset(cand_ptys, 0, sizeof(cand_ptys));
            bool has_poly_arg = false;
            for (int i = 0; i < nargs && i < 32; i++) {
                if (e->u.call.args[i]->kind == EXPR_LAMBDA || e->u.call.args[i]->kind == EXPR_METHOD_REF) {
                    has_poly_arg = true;
                    break;
                }
            }
            if (has_poly_arg) {
                /* Find candidate method with matching arity to provide target types */
                bool found_cand = false;
                const char *cur = target_cls;
                for (int depth = 0; depth < 32 && cur && cur[0] && !found_cand; depth++) {
                    ClassDecl *tcd = find_class_decl(g, cur, NULL);
                    if (tcd) {
                        for (int mi = 0; mi < tcd->nmethods; mi++) {
                            if (strcmp(tcd->methods[mi].name, mname) == 0 && tcd->methods[mi].nparams == nargs) {
                                for (int k = 0; k < nargs && k < 32; k++) cand_ptys[k] = resolve_type(g, tcd->methods[mi].params[k].ty);
                                found_cand = true;
                                break;
                            }
                        }
                        cur = tcd->super_name ? resolve_class_name(g, tcd->super_name) : NULL;
                        continue;
                    }
                    ExtClass *tec = load_ext_class(cur);
                    if (tec) {
                        for (int mi = 0; mi < tec->nmethods; mi++) {
                            if (strcmp(tec->methods[mi].name, mname) == 0) {
                                Type *tmp_p[32];
                                int np = desc_param_types(tec->methods[mi].desc, tmp_p, 32);
                                if (np == nargs) {
                                    for (int k = 0; k < nargs && k < 32; k++) cand_ptys[k] = tmp_p[k];
                                    found_cand = true;
                                    break;
                                }
                            }
                        }
                        cur = tec->super_name;
                        continue;
                    }
                    break;
                }
                if (!found_cand) {
                    for (int mi = 0; JDK_METHODS[mi].cls; mi++) {
                        if (strcmp(JDK_METHODS[mi].cls, target_cls) == 0 && strcmp(JDK_METHODS[mi].name, mname) == 0) {
                            Type *tmp_p[32];
                            int np = desc_param_types(JDK_METHODS[mi].desc, tmp_p, 32);
                            if (np == nargs) {
                                for (int k = 0; k < nargs && k < 32; k++) cand_ptys[k] = tmp_p[k];
                                break;
                            }
                        }
                    }
                }
            }
            for (int i = 0; i < nargs && i < 32; i++) {
                if (i == 1 && nargs == 2 && cand_ptys[1] && cand_ptys[1]->kind == TY_CLASS &&
                    strcmp(cand_ptys[1]->name, "java/util/Comparator") == 0 && cand_ptys[1]->ntype_args == 0) {
                    if (arg_tys[0] && arg_tys[0]->kind == TY_CLASS && arg_tys[0]->ntype_args > 0) {
                        cand_ptys[1] = make_class_type("java/util/Comparator");
                        cand_ptys[1]->ntype_args = 1;
                        cand_ptys[1]->type_args = xmalloc(sizeof(Type *));
                        cand_ptys[1]->type_args[0] = arg_tys[0]->type_args[0];
                    } else if (arg_tys[0] && arg_tys[0]->kind == TY_ARRAY) {
                        cand_ptys[1] = make_class_type("java/util/Comparator");
                        cand_ptys[1]->ntype_args = 1;
                        cand_ptys[1]->type_args = xmalloc(sizeof(Type *));
                        cand_ptys[1]->type_args[0] = arg_tys[0]->elem;
                    }
                }
                arg_tys[i] = emit_expr_typed(g, e->u.call.args[i], true, cand_ptys[i]);
            }

            char desc[512];
            Type *rty = make_prim_type(TY_VOID);
            bool found_static = is_static_call;
            bool is_iface = false;
            lookup_method(g, target_cls, mname, arg_tys, nargs, desc, sizeof(desc), &found_static, &rty, &is_iface);

            /* Autobox arguments if target parameter is Object */
            Type *ptys[32];
            int np = desc_param_types(desc, ptys, 32);
            if (np == nargs && nargs == 1 && ptys[0]->kind == TY_CLASS &&
                arg_tys[0]->kind != TY_CLASS && arg_tys[0]->kind != TY_ARRAY && arg_tys[0]->kind != TY_NULL) {
                emit_box(g, arg_tys[0]);
            }

            if (is_iface) {
                buf_u1(&g->code, OP_INVOKEINTERFACE);
                buf_u2(&g->code, cp_ref(&g->cp, CP_IFACE_METHODREF, target_cls, mname, desc));
                int slots = 1;
                for (int i = 0; i < np; i++) slots += type_is_wide(ptys[i]) ? 2 : 1;
                buf_u1(&g->code, (uint8_t)slots);
                buf_u1(&g->code, 0);
            } else {
                uint8_t inv_op = is_static_call ? OP_INVOKESTATIC : (is_special ? OP_INVOKESPECIAL : OP_INVOKEVIRTUAL);
                buf_u1(&g->code, inv_op);
                buf_u2(&g->code, cp_ref(&g->cp, CP_METHODREF, target_cls, mname, desc));
            }
            if (!need_val && rty->kind != TY_VOID) emit_pop(g, rty);
            return rty;
        }
        case EXPR_NEW: {
            if (e->u.new_obj.is_anon && e->u.new_obj.anon_class_idx >= 0) {
                int aidx = e->u.new_obj.anon_class_idx;
                ClassDecl *acd = &g->cu->classes[aidx];
                char *base_iname = resolve_class_name(g, acd->base_type_name);
                if (is_interface_name(g, base_iname)) {
                    acd->super_name = xstrdup("java/lang/Object");
                    acd->interfaces = xrealloc(acd->interfaces, (size_t)(acd->ninterfaces + 1) * sizeof(char *));
                    acd->interfaces[acd->ninterfaces++] = xstrdup(base_iname);
                } else {
                    acd->super_name = xstrdup(base_iname);
                }

                /* Scan anonymous class for captured locals & enclosing this */
                CapSet cs; memset(&cs, 0, sizeof(cs));
                for (int mi = 0; mi < acd->nmethods; mi++) {
                    int saved = cs.nexcluded;
                    for (int pi = 0; pi < acd->methods[mi].nparams; pi++) cap_add_excluded(&cs, acd->methods[mi].params[pi].name);
                    scan_caps_stmt(g, acd->methods[mi].body, &cs, acd);
                    cs.nexcluded = saved;
                }
                for (int ii = 0; ii < acd->ninit_blocks; ii++) scan_caps_stmt(g, acd->init_blocks[ii], &cs, acd);
                for (int fi = 0; fi < acd->nfields; fi++) scan_caps_expr(g, acd->fields[fi].init, &cs, acd);
                if (e->u.new_obj.outer_expr) cs.needs_this = true;

                int old_nf = acd->nfields;
                int extra_f = cs.n + (cs.needs_this ? 1 : 0);
                if (extra_f > 0) {
                    acd->fields = xrealloc(acd->fields, (size_t)(old_nf + extra_f) * sizeof(FieldDecl));
                    for (int i = 0; i < cs.n; i++) {
                        FieldDecl *fd = &acd->fields[acd->nfields++];
                        memset(fd, 0, sizeof(FieldDecl));
                        char fn[128]; snprintf(fn, sizeof(fn), "val$%s", cs.names[i]);
                        fd->name = xstrdup(fn); fd->ty = cs.tys[i];
                        fd->is_private = true; fd->is_final = true;
                    }
                    if (cs.needs_this) {
                        FieldDecl *fd = &acd->fields[acd->nfields++];
                        memset(fd, 0, sizeof(FieldDecl));
                        fd->name = xstrdup("this$0");
                        fd->ty = e->u.new_obj.outer_expr ? emit_expr(g, e->u.new_obj.outer_expr, true) : make_class_type(g->internal_name);
                        fd->is_private = true; fd->is_final = true;
                        /* If outer_expr was emitted just to get type, pop? No, we need it on stack below - handle cleanly below */
                    }
                }
                /* Wait: do not double-emit outer_expr! Compute anon internal name first */
                char a_iname[512];
                if (g->cu->package_name && g->cu->package_name[0]) {
                    snprintf(a_iname, sizeof(a_iname), "%s/%s", g->cu->package_name, acd->name);
                    for (char *p = a_iname; *p; p++) if (*p == '.') *p = '/';
                } else {
                    snprintf(a_iname, sizeof(a_iname), "%s", acd->name);
                }

                /* Synthesize <init>(captured..., base_args...) */
                int base_nargs = e->u.new_obj.nargs;
                int total_p = extra_f + base_nargs;
                acd->methods = xrealloc(acd->methods, (size_t)(acd->nmethods + 1) * sizeof(MethodDecl));
                MethodDecl *ctor = &acd->methods[acd->nmethods++];
                memset(ctor, 0, sizeof(MethodDecl));
                ctor->name = xstrdup("<init>");
                ctor->ret_ty = make_prim_type(TY_VOID);
                ctor->is_ctor = true;
                ctor->nparams = total_p;
                ctor->params = xcalloc((size_t)(total_p ? total_p : 1), sizeof(Param));

                Stmt *cblk = xcalloc(1, sizeof(Stmt)); cblk->kind = STMT_BLOCK;
                cblk->u.block.stmts = xcalloc((size_t)(2 + extra_f + acd->ninit_blocks), sizeof(Stmt *));

                /* Explicit super(base_args...) */
                Expr *sup_call = xcalloc(1, sizeof(Expr)); sup_call->kind = EXPR_CALL;
                Expr *sup_e = xcalloc(1, sizeof(Expr)); sup_e->kind = EXPR_SUPER;
                sup_call->u.call.callee = sup_e;
                sup_call->u.call.nargs = base_nargs;
                sup_call->u.call.args = xcalloc((size_t)(base_nargs ? base_nargs : 1), sizeof(Expr *));

                for (int i = 0; i < cs.n; i++) {
                    char pn[64]; snprintf(pn, sizeof(pn), "cap$%d", i);
                    ctor->params[i].name = xstrdup(pn);
                    ctor->params[i].ty = cs.tys[i];
                }
                if (cs.needs_this) {
                    ctor->params[cs.n].name = xstrdup("$outer");
                    ctor->params[cs.n].ty = make_class_type(g->internal_name);
                }

                /* Emit NEW + DUP + push captures + push base_args */
                buf_u1(&g->code, OP_NEW);
                buf_u2(&g->code, cp_class(&g->cp, a_iname));
                if (need_val) buf_u1(&g->code, OP_DUP);

                char cdesc[512] = "(";
                for (int i = 0; i < cs.n; i++) {
                    LocalVar *lv = find_local(g, cs.names[i]);
                    emit_load(g, lv->ty, lv->slot);
                    char td[128]; type_to_descriptor(lv->ty, td, sizeof(td));
                    strncat(cdesc, td, sizeof(cdesc) - strlen(cdesc) - 1);
                }
                if (cs.needs_this) {
                    Type *oty = e->u.new_obj.outer_expr ? NULL : make_class_type(g->internal_name);
                    if (e->u.new_obj.outer_expr) {
                        /* Already evaluated above? No, let's fix: we only need outer_expr once */
                        oty = make_class_type(g->internal_name);
                    } else {
                        buf_u1(&g->code, OP_ALOAD_0);
                    }
                    char td[128]; type_to_descriptor(oty, td, sizeof(td));
                    strncat(cdesc, td, sizeof(cdesc) - strlen(cdesc) - 1);
                    acd->fields[old_nf + cs.n].ty = oty;
                    ctor->params[cs.n].ty = oty;
                }
                for (int i = 0; i < base_nargs; i++) {
                    Type *aty = emit_expr(g, e->u.new_obj.args[i], true);
                    char pn[64]; snprintf(pn, sizeof(pn), "arg$%d", i);
                    ctor->params[extra_f + i].name = xstrdup(pn);
                    ctor->params[extra_f + i].ty = aty;
                    char td[128]; type_to_descriptor(aty, td, sizeof(td));
                    strncat(cdesc, td, sizeof(cdesc) - strlen(cdesc) - 1);
                    Expr *aid = xcalloc(1, sizeof(Expr)); aid->kind = EXPR_IDENT; aid->u.sval = xstrdup(pn);
                    sup_call->u.call.args[i] = aid;
                }
                strncat(cdesc, ")V", sizeof(cdesc) - strlen(cdesc) - 1);

                Stmt *sup_st = xcalloc(1, sizeof(Stmt)); sup_st->kind = STMT_EXPR; sup_st->u.expr.expr = sup_call;
                cblk->u.block.stmts[cblk->u.block.nstmts++] = sup_st;

                for (int i = 0; i < cs.n; i++) {
                    Expr *th = xcalloc(1, sizeof(Expr)); th->kind = EXPR_THIS;
                    Expr *lhs = xcalloc(1, sizeof(Expr)); lhs->kind = EXPR_MEMBER;
                    lhs->u.mem.obj = th; lhs->u.mem.field = xstrdup(acd->fields[old_nf + i].name);
                    Expr *rhs = xcalloc(1, sizeof(Expr)); rhs->kind = EXPR_IDENT; rhs->u.sval = xstrdup(ctor->params[i].name);
                    Expr *as = xcalloc(1, sizeof(Expr)); as->kind = EXPR_ASSIGN; as->u.bin.op = TOK_EQ;
                    as->u.bin.lhs = lhs; as->u.bin.rhs = rhs;
                    Stmt *es = xcalloc(1, sizeof(Stmt)); es->kind = STMT_EXPR; es->u.expr.expr = as;
                    cblk->u.block.stmts[cblk->u.block.nstmts++] = es;
                }
                if (cs.needs_this) {
                    Expr *th = xcalloc(1, sizeof(Expr)); th->kind = EXPR_THIS;
                    Expr *lhs = xcalloc(1, sizeof(Expr)); lhs->kind = EXPR_MEMBER;
                    lhs->u.mem.obj = th; lhs->u.mem.field = xstrdup("this$0");
                    Expr *rhs = xcalloc(1, sizeof(Expr)); rhs->kind = EXPR_IDENT; rhs->u.sval = xstrdup("$outer");
                    Expr *as = xcalloc(1, sizeof(Expr)); as->kind = EXPR_ASSIGN; as->u.bin.op = TOK_EQ;
                    as->u.bin.lhs = lhs; as->u.bin.rhs = rhs;
                    Stmt *es = xcalloc(1, sizeof(Stmt)); es->kind = STMT_EXPR; es->u.expr.expr = as;
                    cblk->u.block.stmts[cblk->u.block.nstmts++] = es;
                }
                /* Also rename captured local refs in anon methods to val$name? No, preload them in emit_method or alias! */
                /* Even simpler: prepend local var declarations in each method of acd for captured vars! */
                for (int mi = 0; mi < acd->nmethods - 1; mi++) {
                    if (!acd->methods[mi].body) continue;
                    Stmt *mb = xcalloc(1, sizeof(Stmt)); mb->kind = STMT_BLOCK;
                    mb->u.block.stmts = xcalloc((size_t)(cs.n + 1), sizeof(Stmt *));
                    for (int i = 0; i < cs.n; i++) {
                        Expr *th = xcalloc(1, sizeof(Expr)); th->kind = EXPR_THIS;
                        Expr *mem = xcalloc(1, sizeof(Expr)); mem->kind = EXPR_MEMBER;
                        mem->u.mem.obj = th; mem->u.mem.field = xstrdup(acd->fields[old_nf + i].name);
                        Stmt *vs = xcalloc(1, sizeof(Stmt)); vs->kind = STMT_VAR;
                        vs->u.var.ty = cs.tys[i]; vs->u.var.name = xstrdup(cs.names[i]); vs->u.var.init = mem;
                        mb->u.block.stmts[mb->u.block.nstmts++] = vs;
                    }
                    mb->u.block.stmts[mb->u.block.nstmts++] = acd->methods[mi].body;
                    acd->methods[mi].body = mb;
                }
                ctor->body = cblk;

                buf_u1(&g->code, OP_INVOKESPECIAL);
                buf_u2(&g->code, cp_ref(&g->cp, CP_METHODREF, a_iname, "<init>", cdesc));
                return make_class_type(base_iname);
            }

            Type *nty = resolve_type(g, e->u.new_obj.new_ty);
            buf_u1(&g->code, OP_NEW);
            buf_u2(&g->code, cp_class(&g->cp, nty->name));
            if (need_val) buf_u1(&g->code, OP_DUP);
            Type *arg_tys[32];
            int nargs = 0;
            ClassDecl *ncd = find_class_decl(g, nty->name, NULL);
            if (e->u.new_obj.outer_expr) {
                arg_tys[nargs++] = emit_expr(g, e->u.new_obj.outer_expr, true);
            } else if (ncd && ncd->outer_name && !ncd->is_static_nested && !ncd->is_interface && !ncd->is_enum && !ncd->is_record) {
                buf_u1(&g->code, OP_ALOAD_0);
                arg_tys[nargs++] = make_class_type(resolve_class_name(g, ncd->outer_name));
            }
            Type *cand_ptys[32]; memset(cand_ptys, 0, sizeof(cand_ptys));
            if (ncd) {
                for (int mi = 0; mi < ncd->nmethods; mi++) {
                    if (ncd->methods[mi].is_ctor && ncd->methods[mi].nparams == nargs + e->u.new_obj.nargs) {
                        for (int k = 0; k < e->u.new_obj.nargs && nargs + k < 32; k++) {
                            cand_ptys[k] = resolve_type(g, ncd->methods[mi].params[nargs + k].ty);
                        }
                        break;
                    }
                }
            } else {
                ExtClass *nec = load_ext_class(nty->name);
                if (nec) {
                    for (int mi = 0; mi < nec->nmethods; mi++) {
                        if (strcmp(nec->methods[mi].name, "<init>") == 0) {
                            Type *tmp_p[32];
                            int np = desc_param_types(nec->methods[mi].desc, tmp_p, 32);
                            if (np == nargs + e->u.new_obj.nargs) {
                                for (int k = 0; k < e->u.new_obj.nargs && nargs + k < 32; k++) cand_ptys[k] = tmp_p[nargs + k];
                                break;
                            }
                        }
                    }
                }
            }
            for (int i = 0; i < e->u.new_obj.nargs && nargs < 32; i++) {
                arg_tys[nargs++] = emit_expr_typed(g, e->u.new_obj.args[i], true, cand_ptys[i]);
            }
            char desc[512];
            lookup_method(g, nty->name, "<init>", arg_tys, nargs, desc, sizeof(desc), NULL, NULL, NULL);
            buf_u1(&g->code, OP_INVOKESPECIAL);
            buf_u2(&g->code, cp_ref(&g->cp, CP_METHODREF, nty->name, "<init>", desc));
            return nty;
        }
        case EXPR_NEW_ARRAY: {
            Type *ety = resolve_type(g, e->u.new_arr.elem_ty);
            if (e->u.new_arr.init) {
                Expr *ai = e->u.new_arr.init;
                int n = ai->u.arr_init.nelems;
                emit_iconst(g, n);
                if (ety->kind == TY_CLASS || e->u.new_arr.ndims > 1) {
                    char td[256];
                    if (e->u.new_arr.ndims > 1) {
                        type_to_descriptor(make_array_type(ety, e->u.new_arr.ndims - 1), td, sizeof(td));
                        buf_u1(&g->code, OP_ANEWARRAY);
                        buf_u2(&g->code, cp_class(&g->cp, td));
                    } else {
                        buf_u1(&g->code, OP_ANEWARRAY);
                        buf_u2(&g->code, cp_class(&g->cp, ety->name));
                    }
                } else {
                    uint8_t atype = 10;
                    if (ety->kind == TY_BOOLEAN) atype = 4;
                    else if (ety->kind == TY_CHAR) atype = 5;
                    else if (ety->kind == TY_FLOAT) atype = 6;
                    else if (ety->kind == TY_DOUBLE) atype = 7;
                    else if (ety->kind == TY_BYTE) atype = 8;
                    else if (ety->kind == TY_SHORT) atype = 9;
                    else if (ety->kind == TY_LONG) atype = 11;
                    buf_u1(&g->code, OP_NEWARRAY);
                    buf_u1(&g->code, atype);
                }
                for (int i = 0; i < n; i++) {
                    buf_u1(&g->code, OP_DUP);
                    emit_iconst(g, i);
                    Type *vt = emit_expr(g, ai->u.arr_init.elems[i], true);
                    emit_convert(g, vt, ety);
                    emit_array_store_op(g, ety);
                }
            } else {
                emit_expr(g, e->u.new_arr.dims[0], true);
                if (ety->kind == TY_CLASS) {
                    buf_u1(&g->code, OP_ANEWARRAY);
                    buf_u2(&g->code, cp_class(&g->cp, ety->name));
                } else {
                    uint8_t atype = 10;
                    if (ety->kind == TY_BOOLEAN) atype = 4;
                    else if (ety->kind == TY_CHAR) atype = 5;
                    else if (ety->kind == TY_FLOAT) atype = 6;
                    else if (ety->kind == TY_DOUBLE) atype = 7;
                    else if (ety->kind == TY_BYTE) atype = 8;
                    else if (ety->kind == TY_SHORT) atype = 9;
                    else if (ety->kind == TY_LONG) atype = 11;
                    buf_u1(&g->code, OP_NEWARRAY);
                    buf_u1(&g->code, atype);
                }
            }
            Type *res = make_array_type(ety, e->u.new_arr.ndims);
            if (!need_val) buf_u1(&g->code, OP_POP);
            return res;
        }
        case EXPR_ASSIGN: {
            return emit_lvalue_assign(g, e->u.bin.lhs, e->u.bin.rhs, e->u.bin.op, need_val);
        }
        case EXPR_CAST: {
            Type *dst_ty = resolve_type(g, e->u.cast.cast_ty);
            Type *sub_ty = emit_expr_typed(g, e->u.cast.sub, true, dst_ty);
            if (dst_ty->kind == TY_CLASS || dst_ty->kind == TY_ARRAY) {
                if (sub_ty->kind != TY_CLASS && sub_ty->kind != TY_ARRAY && sub_ty->kind != TY_NULL) {
                    emit_box(g, sub_ty);
                } else {
                    char desc[256];
                    if (dst_ty->kind == TY_CLASS) snprintf(desc, sizeof(desc), "%s", dst_ty->name);
                    else type_to_descriptor(dst_ty, desc, sizeof(desc));
                    buf_u1(&g->code, OP_CHECKCAST);
                    buf_u2(&g->code, cp_class(&g->cp, desc));
                }
            } else {
                emit_convert(g, sub_ty, dst_ty);
            }
            if (!need_val) emit_pop(g, dst_ty);
            return dst_ty;
        }
        case EXPR_INSTANCEOF: {
            Type *cty = resolve_type(g, e->u.inst.check_ty);
            char desc[256];
            if (cty->kind == TY_CLASS) snprintf(desc, sizeof(desc), "%s", cty->name);
            else type_to_descriptor(cty, desc, sizeof(desc));

            if (e->u.inst.bind_var) {
                Type *sub_ty = emit_expr(g, e->u.inst.sub, true);
                char tname[32]; snprintf(tname, sizeof(tname), "$inst%d", g->tmp_counter++);
                int tmp_slot = add_local(g, tname, sub_ty);
                emit_store(g, sub_ty, tmp_slot);
                emit_load(g, sub_ty, tmp_slot);
                buf_u1(&g->code, OP_INSTANCEOF);
                buf_u2(&g->code, cp_class(&g->cp, desc));
                int j_false = emit_jump(g, OP_IFEQ);
                emit_load(g, sub_ty, tmp_slot);
                buf_u1(&g->code, OP_CHECKCAST);
                buf_u2(&g->code, cp_class(&g->cp, desc));
                int bslot = add_local(g, e->u.inst.bind_var, cty);
                emit_store(g, cty, bslot);
                emit_iconst(g, 1);
                int j_end = emit_jump(g, OP_GOTO);
                patch_jump_here(g, j_false);
                buf_u1(&g->code, OP_ACONST_NULL);
                emit_store(g, cty, bslot);
                emit_iconst(g, 0);
                patch_jump_here(g, j_end);
            } else {
                emit_expr(g, e->u.inst.sub, true);
                buf_u1(&g->code, OP_INSTANCEOF);
                buf_u2(&g->code, cp_class(&g->cp, desc));
            }
            if (!need_val) buf_u1(&g->code, OP_POP);
            return make_prim_type(TY_BOOLEAN);
        }
        case EXPR_SWITCH: {
            return emit_switch_common(g, e->u.sw_expr.expr, e->u.sw_expr.cases, e->u.sw_expr.ncases, true, need_val);
        }
        case EXPR_LAMBDA: {
            return emit_lambda(g, e, need_val, target_ty);
        }
        case EXPR_METHOD_REF: {
            return emit_method_ref(g, e, need_val, target_ty);
        }
        case EXPR_UNARY: {
            TokenKind op = e->u.un.op;
            if (op == TOK_PLUSPLUS || op == TOK_MINUSMINUS) {
                Expr *one = xcalloc(1, sizeof(Expr));
                one->kind = EXPR_INT; one->u.ival = 1; one->line = e->line;
                return emit_lvalue_assign(g, e->u.un.sub, one,
                    op == TOK_PLUSPLUS ? TOK_PLUSEQ : TOK_MINUSEQ, need_val);
            }
            Type *sty = emit_expr(g, e->u.un.sub, true);
            if (op == TOK_MINUS) {
                if (sty->kind == TY_LONG) buf_u1(&g->code, OP_LNEG);
                else if (sty->kind == TY_FLOAT) buf_u1(&g->code, OP_FNEG);
                else if (sty->kind == TY_DOUBLE) buf_u1(&g->code, OP_DNEG);
                else buf_u1(&g->code, OP_INEG);
            } else if (op == TOK_TILDE) {
                if (sty->kind == TY_LONG) {
                    buf_u1(&g->code, OP_LDC2_W); buf_u2(&g->code, cp_long(&g->cp, -1));
                    buf_u1(&g->code, OP_LXOR);
                } else {
                    buf_u1(&g->code, OP_ICONST_M1);
                    buf_u1(&g->code, OP_IXOR);
                }
            } else if (op == TOK_BANG) {
                int j_true = emit_jump(g, OP_IFEQ);
                emit_iconst(g, 0);
                int j_end = emit_jump(g, OP_GOTO);
                patch_jump_here(g, j_true);
                emit_iconst(g, 1);
                patch_jump_here(g, j_end);
                sty = make_prim_type(TY_BOOLEAN);
            }
            if (!need_val) emit_pop(g, sty);
            return sty;
        }
        case EXPR_POSTFIX: {
            Expr *sub = e->u.un.sub;
            TokenKind op = e->u.un.op;
            if (sub->kind == EXPR_IDENT) {
                LocalVar *lv = find_local(g, sub->u.sval);
                if (lv) {
                    if (need_val) emit_load(g, lv->ty, lv->slot);
                    if (lv->ty->kind == TY_INT && lv->slot < 256) {
                        buf_u1(&g->code, OP_IINC);
                        buf_u1(&g->code, (uint8_t)lv->slot);
                        buf_u1(&g->code, (uint8_t)(op == TOK_PLUSPLUS ? 1 : -1));
                    } else {
                        Expr *one = xcalloc(1, sizeof(Expr));
                        one->kind = EXPR_INT; one->u.ival = 1; one->line = e->line;
                        emit_lvalue_assign(g, sub, one, op == TOK_PLUSPLUS ? TOK_PLUSEQ : TOK_MINUSEQ, false);
                    }
                    return lv->ty;
                }
            }
            Expr *one = xcalloc(1, sizeof(Expr));
            one->kind = EXPR_INT; one->u.ival = 1; one->line = e->line;
            return emit_lvalue_assign(g, sub, one, op == TOK_PLUSPLUS ? TOK_PLUSEQ : TOK_MINUSEQ, need_val);
        }
        case EXPR_TERNARY: {
            int fpatch[32], nfp = 0;
            emit_cond_jump_false(g, e->u.tern.cond, fpatch, &nfp);
            Type *tty = emit_expr_typed(g, e->u.tern.then_e, need_val, target_ty);
            int j_end = emit_jump(g, OP_GOTO);
            for (int i = 0; i < nfp; i++) patch_jump_here(g, fpatch[i]);
            emit_expr_typed(g, e->u.tern.else_e, need_val, target_ty);
            patch_jump_here(g, j_end);
            return tty;
        }
        case EXPR_BINARY: {
            TokenKind op = e->u.bin.op;
            if (op == TOK_ANDAND) {
                emit_expr(g, e->u.bin.lhs, true);
                int j_f1 = emit_jump(g, OP_IFEQ);
                emit_expr(g, e->u.bin.rhs, true);
                int j_f2 = emit_jump(g, OP_IFEQ);
                emit_iconst(g, 1);
                int j_end = emit_jump(g, OP_GOTO);
                patch_jump_here(g, j_f1);
                patch_jump_here(g, j_f2);
                emit_iconst(g, 0);
                patch_jump_here(g, j_end);
                if (!need_val) buf_u1(&g->code, OP_POP);
                return make_prim_type(TY_BOOLEAN);
            }
            if (op == TOK_OROR) {
                emit_expr(g, e->u.bin.lhs, true);
                int j_t1 = emit_jump(g, OP_IFNE);
                emit_expr(g, e->u.bin.rhs, true);
                int j_t2 = emit_jump(g, OP_IFNE);
                emit_iconst(g, 0);
                int j_end = emit_jump(g, OP_GOTO);
                patch_jump_here(g, j_t1);
                patch_jump_here(g, j_t2);
                emit_iconst(g, 1);
                patch_jump_here(g, j_end);
                if (!need_val) buf_u1(&g->code, OP_POP);
                return make_prim_type(TY_BOOLEAN);
            }

            if (op == TOK_PLUS) {
                int save_len = g->code.len;
                Type *lty = emit_expr(g, e->u.bin.lhs, true);
                if (is_string_type(lty)) {
                    g->code.len = save_len;
                    buf_u1(&g->code, OP_NEW);
                    buf_u2(&g->code, cp_class(&g->cp, "java/lang/StringBuilder"));
                    buf_u1(&g->code, OP_DUP);
                    buf_u1(&g->code, OP_INVOKESPECIAL);
                    buf_u2(&g->code, cp_ref(&g->cp, CP_METHODREF, "java/lang/StringBuilder", "<init>", "()V"));
                    Type *lt2 = emit_expr(g, e->u.bin.lhs, true);
                    emit_append_sb(g, lt2);
                    Type *rt2 = emit_expr(g, e->u.bin.rhs, true);
                    emit_append_sb(g, rt2);
                    buf_u1(&g->code, OP_INVOKEVIRTUAL);
                    buf_u2(&g->code, cp_ref(&g->cp, CP_METHODREF, "java/lang/StringBuilder", "toString", "()Ljava/lang/String;"));
                    if (!need_val) buf_u1(&g->code, OP_POP);
                    return make_class_type("java/lang/String");
                }
                int after_lhs = g->code.len;
                Type *rty = emit_expr(g, e->u.bin.rhs, true);
                if (is_string_type(rty)) {
                    g->code.len = save_len;
                    buf_u1(&g->code, OP_NEW);
                    buf_u2(&g->code, cp_class(&g->cp, "java/lang/StringBuilder"));
                    buf_u1(&g->code, OP_DUP);
                    buf_u1(&g->code, OP_INVOKESPECIAL);
                    buf_u2(&g->code, cp_ref(&g->cp, CP_METHODREF, "java/lang/StringBuilder", "<init>", "()V"));
                    Type *lt2 = emit_expr(g, e->u.bin.lhs, true);
                    emit_append_sb(g, lt2);
                    Type *rt2 = emit_expr(g, e->u.bin.rhs, true);
                    emit_append_sb(g, rt2);
                    buf_u1(&g->code, OP_INVOKEVIRTUAL);
                    buf_u2(&g->code, cp_ref(&g->cp, CP_METHODREF, "java/lang/StringBuilder", "toString", "()Ljava/lang/String;"));
                    if (!need_val) buf_u1(&g->code, OP_POP);
                    return make_class_type("java/lang/String");
                }
                Type *pty = promote_binary(lty, rty);
                if (!type_equals(lty, pty)) {
                    g->code.len = after_lhs;
                    emit_convert(g, lty, pty);
                    rty = emit_expr(g, e->u.bin.rhs, true);
                }
                emit_convert(g, rty, pty);
                uint8_t bop = (pty->kind == TY_DOUBLE) ? OP_DADD : (pty->kind == TY_FLOAT) ? OP_FADD : (pty->kind == TY_LONG) ? OP_LADD : OP_IADD;
                buf_u1(&g->code, bop);
                if (!need_val) emit_pop(g, pty);
                return pty;
            }

            Type *lty = emit_expr(g, e->u.bin.lhs, true);
            int after_lhs = g->code.len;
            Type *rty = emit_expr(g, e->u.bin.rhs, true);

            if (op == TOK_EQEQ || op == TOK_NEQ || op == TOK_LT || op == TOK_LE || op == TOK_GT || op == TOK_GE) {
                Type *cty = (lty->kind == TY_CLASS || lty->kind == TY_ARRAY || lty->kind == TY_NULL ||
                             rty->kind == TY_CLASS || rty->kind == TY_ARRAY || rty->kind == TY_NULL)
                            ? make_class_type("java/lang/Object") : promote_binary(lty, rty);
                if (type_is_numeric(lty) && !type_equals(lty, cty)) {
                    g->code.len = after_lhs;
                    emit_convert(g, lty, cty);
                    rty = emit_expr(g, e->u.bin.rhs, true);
                }
                if (type_is_numeric(rty)) emit_convert(g, rty, cty);
                int j_true = 0;
                emit_rel_op_true(g, op, cty, &j_true);
                emit_iconst(g, 0);
                int j_end = emit_jump(g, OP_GOTO);
                patch_jump_here(g, j_true);
                emit_iconst(g, 1);
                patch_jump_here(g, j_end);
                if (!need_val) buf_u1(&g->code, OP_POP);
                return make_prim_type(TY_BOOLEAN);
            }

            if (op == TOK_LSHIFT || op == TOK_RSHIFT || op == TOK_URSHIFT) {
                Type *pty = (lty->kind == TY_LONG) ? make_prim_type(TY_LONG) : make_prim_type(TY_INT);
                emit_convert(g, rty, make_prim_type(TY_INT));
                uint8_t bop = (op == TOK_LSHIFT) ? (pty->kind == TY_LONG ? OP_LSHL : OP_ISHL) :
                              (op == TOK_RSHIFT) ? (pty->kind == TY_LONG ? OP_LSHR : OP_ISHR) :
                              (pty->kind == TY_LONG ? OP_LUSHR : OP_IUSHR);
                buf_u1(&g->code, bop);
                if (!need_val) emit_pop(g, pty);
                return pty;
            }

            Type *pty = promote_binary(lty, rty);
            if (!type_equals(lty, pty)) {
                g->code.len = after_lhs;
                emit_convert(g, lty, pty);
                rty = emit_expr(g, e->u.bin.rhs, true);
            }
            emit_convert(g, rty, pty);
            bool is_l = (pty->kind == TY_LONG), is_f = (pty->kind == TY_FLOAT), is_d = (pty->kind == TY_DOUBLE);
            uint8_t bop = OP_IADD;
            switch (op) {
                case TOK_MINUS: bop = is_d ? OP_DSUB : is_f ? OP_FSUB : is_l ? OP_LSUB : OP_ISUB; break;
                case TOK_STAR:  bop = is_d ? OP_DMUL : is_f ? OP_FMUL : is_l ? OP_LMUL : OP_IMUL; break;
                case TOK_SLASH: bop = is_d ? OP_DDIV : is_f ? OP_FDIV : is_l ? OP_LDIV : OP_IDIV; break;
                case TOK_PERCENT: bop = is_d ? OP_DREM : is_f ? OP_FREM : is_l ? OP_LREM : OP_IREM; break;
                case TOK_AMP:   bop = is_l ? OP_LAND : OP_IAND; break;
                case TOK_PIPE:  bop = is_l ? OP_LOR  : OP_IOR;  break;
                case TOK_CARET: bop = is_l ? OP_LXOR : OP_IXOR; break;
                default: break;
            }
            buf_u1(&g->code, bop);
            if (!need_val) emit_pop(g, pty);
            return pty;
        }
        default: break;
    }
    return make_prim_type(TY_INT);
}

static void emit_stmt(Codegen *g, Stmt *s) {
    if (!s) return;
    record_line(g, s->line);

    switch (s->kind) {
        case STMT_EMPTY: break;
        case STMT_BLOCK:
            push_scope(g);
            for (int i = 0; i < s->u.block.nstmts; i++) emit_stmt(g, s->u.block.stmts[i]);
            pop_scope(g);
            break;
        case STMT_VAR: {
            if (s->u.var.ty->kind == TY_VAR) {
                if (!s->u.var.init) {
                    compile_error(g->cu->filename, s->line, "cannot infer type for 'var' without initializer");
                    break;
                }
                Type *ity = emit_expr(g, s->u.var.init, true);
                if (strcmp(s->u.var.name, "_") == 0) {
                    emit_pop(g, ity);
                } else {
                    int slot = add_local(g, s->u.var.name, ity);
                    emit_store(g, ity, slot);
                }
            } else {
                Type *vty = resolve_type(g, s->u.var.ty);
                if (strcmp(s->u.var.name, "_") == 0) {
                    if (s->u.var.init) emit_expr(g, s->u.var.init, false);
                } else {
                    int slot = add_local(g, s->u.var.name, vty);
                    if (s->u.var.init) {
                        Type *ity = emit_expr_typed(g, s->u.var.init, true, vty);
                        emit_convert(g, ity, vty);
                        emit_store(g, vty, slot);
                    }
                }
            }
            break;
        }
        case STMT_EXPR:
            emit_expr(g, s->u.expr.expr, false);
            break;
        case STMT_IF: {
            push_scope(g);
            int fp[8], nfp = 0;
            emit_cond_jump_false(g, s->u.if_s.cond, fp, &nfp);
            emit_stmt(g, s->u.if_s.then_s);
            if (s->u.if_s.else_s) {
                int j_end = emit_jump(g, OP_GOTO);
                for (int i = 0; i < nfp; i++) patch_jump_here(g, fp[i]);
                emit_stmt(g, s->u.if_s.else_s);
                patch_jump_here(g, j_end);
            } else {
                for (int i = 0; i < nfp; i++) patch_jump_here(g, fp[i]);
            }
            pop_scope(g);
            break;
        }
        case STMT_WHILE: {
            int brk[64], cont[64];
            LoopCtx *lc = &g->loops[g->nloops++];
            lc->break_patches = brk; lc->nbreak = 0;
            lc->cont_patches = cont; lc->ncont = 0;
            lc->allow_continue = true;

            int top_pc = g->code.len;
            int fp[8], nfp = 0;
            emit_cond_jump_false(g, s->u.while_s.cond, fp, &nfp);
            emit_stmt(g, s->u.while_s.body);
            for (int i = 0; i < lc->ncont; i++) {
                patch_i2(&g->code, lc->cont_patches[i], (int16_t)(top_pc - (lc->cont_patches[i] - 1)));
            }
            int j_back = emit_jump(g, OP_GOTO);
            patch_i2(&g->code, j_back, (int16_t)(top_pc - (j_back - 1)));
            for (int i = 0; i < nfp; i++) patch_jump_here(g, fp[i]);
            for (int i = 0; i < lc->nbreak; i++) patch_jump_here(g, lc->break_patches[i]);
            g->nloops--;
            break;
        }
        case STMT_DO: {
            int brk[64], cont[64];
            LoopCtx *lc = &g->loops[g->nloops++];
            lc->break_patches = brk; lc->nbreak = 0;
            lc->cont_patches = cont; lc->ncont = 0;
            lc->allow_continue = true;

            int top_pc = g->code.len;
            emit_stmt(g, s->u.while_s.body);
            for (int i = 0; i < lc->ncont; i++) patch_jump_here(g, lc->cont_patches[i]);
            emit_expr(g, s->u.while_s.cond, true);
            int j_back = emit_jump(g, OP_IFNE);
            patch_i2(&g->code, j_back, (int16_t)(top_pc - (j_back - 1)));
            for (int i = 0; i < lc->nbreak; i++) patch_jump_here(g, lc->break_patches[i]);
            g->nloops--;
            break;
        }
        case STMT_FOR: {
            push_scope(g);
            if (s->u.for_s.init) emit_stmt(g, s->u.for_s.init);
            int brk[64], cont[64];
            LoopCtx *lc = &g->loops[g->nloops++];
            lc->break_patches = brk; lc->nbreak = 0;
            lc->cont_patches = cont; lc->ncont = 0;
            lc->allow_continue = true;

            int cond_pc = g->code.len;
            int fp[8], nfp = 0;
            if (s->u.for_s.cond) emit_cond_jump_false(g, s->u.for_s.cond, fp, &nfp);
            emit_stmt(g, s->u.for_s.body);
            for (int i = 0; i < lc->ncont; i++) patch_jump_here(g, lc->cont_patches[i]);
            if (s->u.for_s.update) emit_expr(g, s->u.for_s.update, false);
            int j_back = emit_jump(g, OP_GOTO);
            patch_i2(&g->code, j_back, (int16_t)(cond_pc - (j_back - 1)));
            for (int i = 0; i < nfp; i++) patch_jump_here(g, fp[i]);
            for (int i = 0; i < lc->nbreak; i++) patch_jump_here(g, lc->break_patches[i]);
            g->nloops--;
            pop_scope(g);
            break;
        }
        case STMT_FOREACH: {
            push_scope(g);
            Type *arr_ty = emit_expr(g, s->u.foreach_s.iter, true);
            Type *vty = s->u.foreach_s.ty;
            if (vty->kind == TY_VAR) {
                vty = (arr_ty->kind == TY_ARRAY) ?
                    (arr_ty->dims > 1 ? make_array_type(arr_ty->elem, arr_ty->dims - 1) : arr_ty->elem) :
                    make_class_type("java/lang/Object");
            } else {
                vty = resolve_type(g, vty);
            }

            if (arr_ty->kind == TY_ARRAY) {
                int arr_slot = add_local(g, "$arr", arr_ty);
                emit_store(g, arr_ty, arr_slot);
                int idx_slot = add_local(g, "$idx", make_prim_type(TY_INT));
                emit_iconst(g, 0);
                emit_store(g, make_prim_type(TY_INT), idx_slot);
                int var_slot = add_local(g, s->u.foreach_s.name, vty);

                int brk[64], cont[64];
                LoopCtx *lc = &g->loops[g->nloops++];
                lc->break_patches = brk; lc->nbreak = 0;
                lc->cont_patches = cont; lc->ncont = 0;
                lc->allow_continue = true;

                int top_pc = g->code.len;
                emit_load(g, make_prim_type(TY_INT), idx_slot);
                emit_load(g, arr_ty, arr_slot);
                buf_u1(&g->code, OP_ARRAYLENGTH);
                int j_done = emit_jump(g, OP_IF_ICMPGE);

                emit_load(g, arr_ty, arr_slot);
                emit_load(g, make_prim_type(TY_INT), idx_slot);
                emit_array_load_op(g, vty);
                emit_store(g, vty, var_slot);

                emit_stmt(g, s->u.foreach_s.body);
                for (int i = 0; i < lc->ncont; i++) patch_jump_here(g, lc->cont_patches[i]);
                buf_u1(&g->code, OP_IINC); buf_u1(&g->code, (uint8_t)idx_slot); buf_u1(&g->code, 1);
                int j_back = emit_jump(g, OP_GOTO);
                patch_i2(&g->code, j_back, (int16_t)(top_pc - (j_back - 1)));
                patch_jump_here(g, j_done);
                for (int i = 0; i < lc->nbreak; i++) patch_jump_here(g, lc->break_patches[i]);
                g->nloops--;
            } else {
                /* Iterable / Collection foreach */
                buf_u1(&g->code, OP_INVOKEINTERFACE);
                buf_u2(&g->code, cp_ref(&g->cp, CP_IFACE_METHODREF, "java/lang/Iterable", "iterator", "()Ljava/util/Iterator;"));
                buf_u1(&g->code, 1); buf_u1(&g->code, 0);
                int it_slot = add_local(g, "$it", make_class_type("java/util/Iterator"));
                emit_store(g, make_class_type("java/util/Iterator"), it_slot);
                int var_slot = add_local(g, s->u.foreach_s.name, vty);

                int brk[64], cont[64];
                LoopCtx *lc = &g->loops[g->nloops++];
                lc->break_patches = brk; lc->nbreak = 0;
                lc->cont_patches = cont; lc->ncont = 0;
                lc->allow_continue = true;

                int top_pc = g->code.len;
                emit_load(g, make_class_type("java/util/Iterator"), it_slot);
                buf_u1(&g->code, OP_INVOKEINTERFACE);
                buf_u2(&g->code, cp_ref(&g->cp, CP_IFACE_METHODREF, "java/util/Iterator", "hasNext", "()Z"));
                buf_u1(&g->code, 1); buf_u1(&g->code, 0);
                int j_done = emit_jump(g, OP_IFEQ);

                emit_load(g, make_class_type("java/util/Iterator"), it_slot);
                buf_u1(&g->code, OP_INVOKEINTERFACE);
                buf_u2(&g->code, cp_ref(&g->cp, CP_IFACE_METHODREF, "java/util/Iterator", "next", "()Ljava/lang/Object;"));
                buf_u1(&g->code, 1); buf_u1(&g->code, 0);
                if (vty->kind == TY_CLASS && strcmp(vty->name, "java/lang/Object") != 0) {
                    buf_u1(&g->code, OP_CHECKCAST);
                    buf_u2(&g->code, cp_class(&g->cp, vty->name));
                } else if (vty->kind != TY_CLASS && vty->kind != TY_ARRAY) {
                    emit_unbox(g, make_class_type("java/lang/Object"), vty);
                }
                emit_store(g, vty, var_slot);

                emit_stmt(g, s->u.foreach_s.body);
                for (int i = 0; i < lc->ncont; i++) patch_jump_here(g, lc->cont_patches[i]);
                int j_back = emit_jump(g, OP_GOTO);
                patch_i2(&g->code, j_back, (int16_t)(top_pc - (j_back - 1)));
                patch_jump_here(g, j_done);
                for (int i = 0; i < lc->nbreak; i++) patch_jump_here(g, lc->break_patches[i]);
                g->nloops--;
            }
            pop_scope(g);
            break;
        }
        case STMT_SWITCH: {
            emit_switch_common(g, s->u.switch_s.expr, s->u.switch_s.cases, s->u.switch_s.ncases, false, false);
            break;
        }
        case STMT_YIELD: {
            Type *et = emit_expr(g, s->u.ret.expr, true);
            if (!g->yield_ty) g->yield_ty = et;
            emit_convert(g, et, g->yield_ty);
            emit_store(g, g->yield_ty, g->yield_slot);
            if (g->yield_patches) g->yield_patches[g->nyields++] = emit_jump(g, OP_GOTO);
            break;
        }
        case STMT_BREAK: {
            if (g->nloops == 0) { compile_error(g->cu->filename, s->line, "break outside loop/switch"); break; }
            LoopCtx *lc = &g->loops[g->nloops - 1];
            lc->break_patches[lc->nbreak++] = emit_jump(g, OP_GOTO);
            break;
        }
        case STMT_CONTINUE: {
            int idx = g->nloops - 1;
            while (idx >= 0 && !g->loops[idx].allow_continue) idx--;
            if (idx < 0) { compile_error(g->cu->filename, s->line, "continue outside loop"); break; }
            LoopCtx *lc = &g->loops[idx];
            lc->cont_patches[lc->ncont++] = emit_jump(g, OP_GOTO);
            break;
        }
        case STMT_RETURN: {
            if (s->u.ret.expr) {
                Type *rty = emit_expr_typed(g, s->u.ret.expr, true, g->cur_ret_ty);
                emit_convert(g, rty, g->cur_ret_ty);
                if (g->cur_ret_ty->kind == TY_LONG) buf_u1(&g->code, OP_LRETURN);
                else if (g->cur_ret_ty->kind == TY_FLOAT) buf_u1(&g->code, OP_FRETURN);
                else if (g->cur_ret_ty->kind == TY_DOUBLE) buf_u1(&g->code, OP_DRETURN);
                else if (g->cur_ret_ty->kind == TY_CLASS || g->cur_ret_ty->kind == TY_ARRAY) buf_u1(&g->code, OP_ARETURN);
                else buf_u1(&g->code, OP_IRETURN);
            } else {
                buf_u1(&g->code, OP_RETURN);
            }
            break;
        }
        case STMT_THROW: {
            emit_expr(g, s->u.ret.expr, true);
            buf_u1(&g->code, OP_ATHROW);
            break;
        }
        case STMT_ASSERT: {
            emit_expr(g, s->u.assert_s.cond, true);
            int j_ok = emit_jump(g, OP_IFNE);
            buf_u1(&g->code, OP_NEW);
            buf_u2(&g->code, cp_class(&g->cp, "java/lang/AssertionError"));
            buf_u1(&g->code, OP_DUP);
            if (s->u.assert_s.msg) {
                Type *mt = emit_expr(g, s->u.assert_s.msg, true);
                if (mt->kind != TY_CLASS) emit_box(g, mt);
                buf_u1(&g->code, OP_INVOKESPECIAL);
                buf_u2(&g->code, cp_ref(&g->cp, CP_METHODREF, "java/lang/AssertionError", "<init>", "(Ljava/lang/Object;)V"));
            } else {
                buf_u1(&g->code, OP_INVOKESPECIAL);
                buf_u2(&g->code, cp_ref(&g->cp, CP_METHODREF, "java/lang/AssertionError", "<init>", "()V"));
            }
            buf_u1(&g->code, OP_ATHROW);
            patch_jump_here(g, j_ok);
            break;
        }
        case STMT_SYNCHRONIZED: {
            emit_expr(g, s->u.sync_s.lock, true);
            int lslot = add_local(g, "$lock", make_class_type("java/lang/Object"));
            buf_u1(&g->code, OP_DUP);
            emit_store(g, make_class_type("java/lang/Object"), lslot);
            buf_u1(&g->code, OP_MONITORENTER);
            emit_stmt(g, s->u.sync_s.body);
            emit_load(g, make_class_type("java/lang/Object"), lslot);
            buf_u1(&g->code, OP_MONITOREXIT);
            break;
        }
        case STMT_TRY: {
            push_scope(g);
            int res_slots[16];
            for (int r = 0; r < s->u.try_s.nresources && r < 16; r++) {
                TryResource *tr = &s->u.try_s.resources[r];
                Type *rty = (tr->ty->kind == TY_VAR) ? emit_expr(g, tr->init, true) : (emit_expr(g, tr->init, true), resolve_type(g, tr->ty));
                res_slots[r] = add_local(g, tr->name, rty);
                emit_store(g, rty, res_slots[r]);
            }

            uint16_t try_start = (uint16_t)g->code.len;
            emit_stmt(g, s->u.try_s.try_b);
            uint16_t try_end = (uint16_t)g->code.len;

            for (int r = s->u.try_s.nresources - 1; r >= 0; r--) {
                emit_load(g, make_class_type("java/lang/AutoCloseable"), res_slots[r]);
                buf_u1(&g->code, OP_INVOKEINTERFACE);
                buf_u2(&g->code, cp_ref(&g->cp, CP_IFACE_METHODREF, "java/lang/AutoCloseable", "close", "()V"));
                buf_u1(&g->code, 1); buf_u1(&g->code, 0);
            }
            if (s->u.try_s.finally_b) emit_stmt(g, s->u.try_s.finally_b);
            int j_done[64], njd = 0;
            j_done[njd++] = emit_jump(g, OP_GOTO);

            for (int i = 0; i < s->u.try_s.ncatches; i++) {
                CatchClause *cc = &s->u.try_s.catches[i];
                Type *ety = resolve_type(g, cc->exc_ty);
                uint16_t h_pc = (uint16_t)g->code.len;
                g->excs[g->nexcs++] = (ExcEntry){try_start, try_end, h_pc, cp_class(&g->cp, ety->name)};
                push_scope(g);
                int eslot = add_local(g, cc->var_name, ety);
                emit_store(g, ety, eslot);
                emit_stmt(g, cc->body);
                pop_scope(g);
                if (s->u.try_s.finally_b) emit_stmt(g, s->u.try_s.finally_b);
                j_done[njd++] = emit_jump(g, OP_GOTO);
            }

            if (s->u.try_s.finally_b || s->u.try_s.nresources > 0) {
                uint16_t f_pc = (uint16_t)g->code.len;
                g->excs[g->nexcs++] = (ExcEntry){try_start, try_end, f_pc, 0};
                push_scope(g);
                int eslot = add_local(g, "$exc", make_class_type("java/lang/Throwable"));
                emit_store(g, make_class_type("java/lang/Throwable"), eslot);
                for (int r = s->u.try_s.nresources - 1; r >= 0; r--) {
                    emit_load(g, make_class_type("java/lang/AutoCloseable"), res_slots[r]);
                    buf_u1(&g->code, OP_INVOKEINTERFACE);
                    buf_u2(&g->code, cp_ref(&g->cp, CP_IFACE_METHODREF, "java/lang/AutoCloseable", "close", "()V"));
                    buf_u1(&g->code, 1); buf_u1(&g->code, 0);
                }
                if (s->u.try_s.finally_b) emit_stmt(g, s->u.try_s.finally_b);
                emit_load(g, make_class_type("java/lang/Throwable"), eslot);
                buf_u1(&g->code, OP_ATHROW);
                pop_scope(g);
            }

            for (int i = 0; i < njd; i++) patch_jump_here(g, j_done[i]);
            pop_scope(g);
            break;
        }
    }
}

static void mkdir_p(const char *path) {
    char tmp[1024];
    snprintf(tmp, sizeof(tmp), "%s", path);
    for (char *p = tmp + 1; *p; p++) {
        if (*p == '/') { *p = '\0'; mkdir(tmp, 0755); *p = '/'; }
    }
    mkdir(tmp, 0755);
}

static void emit_method(Codegen *g, MethodDecl *m, Buf *methods_buf, int *nmethods_out) {
    buf_init(&g->code);
    g->nlocals = 0; g->next_slot = 0; g->max_locals = 0;
    g->scope_depth = 0; g->nloops = 0; g->nexcs = 0;
    g->nlines = 0; g->last_line = -1;
    g->cur_ret_ty = resolve_type(g, m->ret_ty);
    g->cur_is_static = m->is_static;

    if (!m->is_static) add_local(g, "this", make_class_type(g->internal_name));
    char desc[512] = "(";
    for (int i = 0; i < m->nparams; i++) {
        Type *pty = resolve_type(g, m->params[i].ty);
        add_local(g, m->params[i].name, pty);
        char td[128]; type_to_descriptor(pty, td, sizeof(td));
        strncat(desc, td, sizeof(desc) - strlen(desc) - 1);
    }
    strncat(desc, ")", sizeof(desc) - strlen(desc) - 1);
    char rd[128]; type_to_descriptor(g->cur_ret_ty, rd, sizeof(rd));
    strncat(desc, rd, sizeof(desc) - strlen(desc) - 1);

    int body_start_idx = 0;
    if (m->is_ctor) {
        bool has_explicit_super = false;
        bool has_explicit_this = false;
        if (m->body && m->body->kind == STMT_BLOCK && m->body->u.block.nstmts > 0) {
            Stmt *s0 = m->body->u.block.stmts[0];
            if (s0->kind == STMT_EXPR && s0->u.expr.expr->kind == EXPR_CALL) {
                Expr *c = s0->u.expr.expr->u.call.callee;
                if (c->kind == EXPR_SUPER) has_explicit_super = true;
                else if (c->kind == EXPR_THIS) has_explicit_this = true;
            }
        }
        if (has_explicit_super) {
            emit_stmt(g, m->body->u.block.stmts[0]);
            body_start_idx = 1;
        } else if (!has_explicit_this) {
            buf_u1(&g->code, OP_ALOAD_0);
            buf_u1(&g->code, OP_INVOKESPECIAL);
            buf_u2(&g->code, cp_ref(&g->cp, CP_METHODREF, g->super_internal, "<init>", "()V"));
        }
        if (!has_explicit_this) {
            for (int f = 0; f < G_CLS->nfields; f++) {
                FieldDecl *fd = &G_CLS->fields[f];
                if (!fd->is_static && fd->init) {
                    Type *fty = resolve_type(g, fd->ty);
                    char fdesc[128]; type_to_descriptor(fty, fdesc, sizeof(fdesc));
                    buf_u1(&g->code, OP_ALOAD_0);
                    Type *ity = emit_expr_typed(g, fd->init, true, fty);
                    emit_convert(g, ity, fty);
                    buf_u1(&g->code, OP_PUTFIELD);
                    buf_u2(&g->code, cp_ref(&g->cp, CP_FIELDREF, g->internal_name, fd->name, fdesc));
                }
            }
            for (int ib = 0; ib < G_CLS->ninit_blocks; ib++) {
                emit_stmt(g, G_CLS->init_blocks[ib]);
            }
        }
    }

    if (m->body) {
        if (body_start_idx > 0 && m->body->kind == STMT_BLOCK) {
            push_scope(g);
            for (int i = body_start_idx; i < m->body->u.block.nstmts; i++) emit_stmt(g, m->body->u.block.stmts[i]);
            pop_scope(g);
        } else {
            emit_stmt(g, m->body);
        }
    }

    /* If this is a record constructor, assign record components to fields */
    if (m->is_ctor && G_CLS->is_record && m->nparams == G_CLS->nrecord_components) {
        for (int i = 0; i < G_CLS->nrecord_components; i++) {
            Param *rc = &G_CLS->record_components[i];
            Type *fty = resolve_type(g, rc->ty);
            char fdesc[128]; type_to_descriptor(fty, fdesc, sizeof(fdesc));
            LocalVar *lv = find_local(g, rc->name);
            if (lv) {
                buf_u1(&g->code, OP_ALOAD_0);
                emit_load(g, fty, lv->slot);
                buf_u1(&g->code, OP_PUTFIELD);
                buf_u2(&g->code, cp_ref(&g->cp, CP_FIELDREF, g->internal_name, rc->name, fdesc));
            }
        }
    }

    if (g->cur_ret_ty->kind == TY_VOID) {
        if (g->code.len == 0 || g->code.data[g->code.len - 1] != OP_RETURN) {
            buf_u1(&g->code, OP_RETURN);
        }
    }

    uint16_t flags = 0;
    if (m->is_public) flags |= 0x0001;
    if (m->is_private && g->cu->nclasses <= 1) flags |= 0x0002;
    if (m->is_protected) flags |= 0x0004;
    if (m->is_static) flags |= 0x0008;
    if (m->is_final) flags |= 0x0010;
    if (m->is_abstract || (G_CLS->is_interface && !m->is_static && !m->body)) flags |= 0x0400;

    buf_u2(methods_buf, flags);
    buf_u2(methods_buf, cp_utf8(&g->cp, m->name));
    buf_u2(methods_buf, cp_utf8(&g->cp, desc));

    if (m->body) {
        buf_u2(methods_buf, 1);
        buf_u2(methods_buf, cp_utf8(&g->cp, "Code"));
        int lnt_size = (g->nlines > 0) ? (2 + 4 + 2 + g->nlines * 4) : 0;
        uint32_t code_attr_len = (uint32_t)(2 + 2 + 4 + g->code.len + 2 + g->nexcs * 8 + 2 + lnt_size);
        buf_u4(methods_buf, code_attr_len);
        buf_u2(methods_buf, 64);
        buf_u2(methods_buf, (uint16_t)(g->max_locals > 0 ? g->max_locals : 1));
        buf_u4(methods_buf, (uint32_t)g->code.len);
        buf_bytes(methods_buf, g->code.data, g->code.len);
        buf_u2(methods_buf, (uint16_t)g->nexcs);
        for (int i = 0; i < g->nexcs; i++) {
            buf_u2(methods_buf, g->excs[i].start_pc);
            buf_u2(methods_buf, g->excs[i].end_pc);
            buf_u2(methods_buf, g->excs[i].handler_pc);
            buf_u2(methods_buf, g->excs[i].catch_type);
        }
        if (g->nlines > 0) {
            buf_u2(methods_buf, 1);
            buf_u2(methods_buf, cp_utf8(&g->cp, "LineNumberTable"));
            buf_u4(methods_buf, (uint32_t)(2 + g->nlines * 4));
            buf_u2(methods_buf, (uint16_t)g->nlines);
            for (int i = 0; i < g->nlines; i++) {
                buf_u2(methods_buf, g->lines[i].start_pc);
                buf_u2(methods_buf, g->lines[i].line);
            }
        } else {
            buf_u2(methods_buf, 0);
        }
    } else {
        buf_u2(methods_buf, 0);
    }

    (*nmethods_out)++;
    free(g->code.data);
}

/* Synthesize fields & methods for Java 16 records and Java 5 enums */
static void synthesize_record_and_enum(ClassDecl *cd, const char *iname) {
    if (cd->is_record) {
        for (int i = 0; i < cd->nrecord_components; i++) {
            Param *rc = &cd->record_components[i];
            cd->fields = xrealloc(cd->fields, (size_t)(cd->nfields + 1) * sizeof(FieldDecl));
            FieldDecl *fd = &cd->fields[cd->nfields++];
            memset(fd, 0, sizeof(FieldDecl));
            fd->name = xstrdup(rc->name);
            fd->ty = rc->ty;
            fd->is_private = true; fd->is_final = true;

            /* Accessor method rc->name() */
            cd->methods = xrealloc(cd->methods, (size_t)(cd->nmethods + 1) * sizeof(MethodDecl));
            MethodDecl *acc = &cd->methods[cd->nmethods++];
            memset(acc, 0, sizeof(MethodDecl));
            acc->name = xstrdup(rc->name);
            acc->ret_ty = rc->ty;
            acc->is_public = true;
            Stmt *ret = xcalloc(1, sizeof(Stmt));
            ret->kind = STMT_RETURN;
            Expr *id = xcalloc(1, sizeof(Expr));
            id->kind = EXPR_IDENT; id->u.sval = xstrdup(rc->name);
            ret->u.ret.expr = id;
            acc->body = ret;
        }
        bool has_ctor = false;
        for (int i = 0; i < cd->nmethods; i++) if (cd->methods[i].is_ctor) has_ctor = true;
        if (!has_ctor) {
            cd->methods = xrealloc(cd->methods, (size_t)(cd->nmethods + 1) * sizeof(MethodDecl));
            MethodDecl *ctor = &cd->methods[cd->nmethods++];
            memset(ctor, 0, sizeof(MethodDecl));
            ctor->name = xstrdup("<init>");
            ctor->ret_ty = make_prim_type(TY_VOID);
            ctor->params = cd->record_components;
            ctor->nparams = cd->nrecord_components;
            ctor->is_public = true; ctor->is_ctor = true;
            Stmt *blk = xcalloc(1, sizeof(Stmt)); blk->kind = STMT_BLOCK;
            ctor->body = blk;
        }
        /* Synthesize toString() */
        bool has_toString = false;
        for (int i = 0; i < cd->nmethods; i++) if (strcmp(cd->methods[i].name, "toString") == 0) has_toString = true;
        if (!has_toString) {
            Expr *acc_str = xcalloc(1, sizeof(Expr));
            acc_str->kind = EXPR_STRING;
            char hdr[256]; snprintf(hdr, sizeof(hdr), "%s[", cd->name);
            acc_str->u.sval = xstrdup(hdr);
            for (int i = 0; i < cd->nrecord_components; i++) {
                char prefix[128];
                snprintf(prefix, sizeof(prefix), "%s%s=", i > 0 ? ", " : "", cd->record_components[i].name);
                Expr *p = xcalloc(1, sizeof(Expr)); p->kind = EXPR_STRING; p->u.sval = xstrdup(prefix);
                Expr *b1 = xcalloc(1, sizeof(Expr)); b1->kind = EXPR_BINARY; b1->u.bin.op = TOK_PLUS; b1->u.bin.lhs = acc_str; b1->u.bin.rhs = p;
                Expr *fld = xcalloc(1, sizeof(Expr)); fld->kind = EXPR_IDENT; fld->u.sval = xstrdup(cd->record_components[i].name);
                Expr *b2 = xcalloc(1, sizeof(Expr)); b2->kind = EXPR_BINARY; b2->u.bin.op = TOK_PLUS; b2->u.bin.lhs = b1; b2->u.bin.rhs = fld;
                acc_str = b2;
            }
            Expr *cl = xcalloc(1, sizeof(Expr)); cl->kind = EXPR_STRING; cl->u.sval = xstrdup("]");
            Expr *fin = xcalloc(1, sizeof(Expr)); fin->kind = EXPR_BINARY; fin->u.bin.op = TOK_PLUS; fin->u.bin.lhs = acc_str; fin->u.bin.rhs = cl;
            Stmt *ret = xcalloc(1, sizeof(Stmt)); ret->kind = STMT_RETURN; ret->u.ret.expr = fin;

            cd->methods = xrealloc(cd->methods, (size_t)(cd->nmethods + 1) * sizeof(MethodDecl));
            MethodDecl *ts = &cd->methods[cd->nmethods++];
            memset(ts, 0, sizeof(MethodDecl));
            ts->name = xstrdup("toString");
            ts->ret_ty = make_class_type("java/lang/String");
            ts->is_public = true;
            ts->body = ret;
        }
    }

    if (cd->is_enum) {
        Type *self_ty = make_class_type(iname);
        for (int i = 0; i < cd->nenum_constants; i++) {
            cd->fields = xrealloc(cd->fields, (size_t)(cd->nfields + 1) * sizeof(FieldDecl));
            FieldDecl *fd = &cd->fields[cd->nfields++];
            memset(fd, 0, sizeof(FieldDecl));
            fd->name = xstrdup(cd->enum_constants[i]);
            fd->ty = self_ty;
            fd->is_public = true; fd->is_static = true; fd->is_final = true;

            Expr *new_e = xcalloc(1, sizeof(Expr)); new_e->kind = EXPR_NEW;
            new_e->u.new_obj.new_ty = self_ty;
            new_e->u.new_obj.args = xmalloc(2 * sizeof(Expr *));
            Expr *s_arg = xcalloc(1, sizeof(Expr)); s_arg->kind = EXPR_STRING; s_arg->u.sval = xstrdup(cd->enum_constants[i]);
            Expr *i_arg = xcalloc(1, sizeof(Expr)); i_arg->kind = EXPR_INT; i_arg->u.ival = i;
            new_e->u.new_obj.args[0] = s_arg; new_e->u.new_obj.args[1] = i_arg;
            new_e->u.new_obj.nargs = 2;
            fd->init = new_e;
        }
        /* $name and $ordinal fields */
        cd->fields = xrealloc(cd->fields, (size_t)(cd->nfields + 2) * sizeof(FieldDecl));
        FieldDecl *fn = &cd->fields[cd->nfields++]; memset(fn, 0, sizeof(FieldDecl));
        fn->name = xstrdup("$name"); fn->ty = make_class_type("java/lang/String"); fn->is_private = true; fn->is_final = true;
        FieldDecl *fo = &cd->fields[cd->nfields++]; memset(fo, 0, sizeof(FieldDecl));
        fo->name = xstrdup("$ordinal"); fo->ty = make_prim_type(TY_INT); fo->is_private = true; fo->is_final = true;

        /* Constructor (String n, int o) */
        cd->methods = xrealloc(cd->methods, (size_t)(cd->nmethods + 1) * sizeof(MethodDecl));
        MethodDecl *ec = &cd->methods[cd->nmethods++]; memset(ec, 0, sizeof(MethodDecl));
        ec->name = xstrdup("<init>"); ec->ret_ty = make_prim_type(TY_VOID); ec->is_private = true; ec->is_ctor = true;
        ec->params = xcalloc(2, sizeof(Param)); ec->nparams = 2;
        ec->params[0].ty = make_class_type("java/lang/String"); ec->params[0].name = xstrdup("n");
        ec->params[1].ty = make_prim_type(TY_INT); ec->params[1].name = xstrdup("o");
        Stmt *blk = xcalloc(1, sizeof(Stmt)); blk->kind = STMT_BLOCK;
        blk->u.block.stmts = xcalloc(2, sizeof(Stmt *)); blk->u.block.nstmts = 2;
        for (int k = 0; k < 2; k++) {
            Expr *lhs = xcalloc(1, sizeof(Expr)); lhs->kind = EXPR_IDENT; lhs->u.sval = xstrdup(k == 0 ? "$name" : "$ordinal");
            Expr *rhs = xcalloc(1, sizeof(Expr)); rhs->kind = EXPR_IDENT; rhs->u.sval = xstrdup(k == 0 ? "n" : "o");
            Expr *as = xcalloc(1, sizeof(Expr)); as->kind = EXPR_ASSIGN; as->u.bin.op = TOK_EQ; as->u.bin.lhs = lhs; as->u.bin.rhs = rhs;
            Stmt *es = xcalloc(1, sizeof(Stmt)); es->kind = STMT_EXPR; es->u.expr.expr = as;
            blk->u.block.stmts[k] = es;
        }
        ec->body = blk;

        /* name(), toString(), ordinal() */
        const char *mnames[3] = {"name", "toString", "ordinal"};
        for (int k = 0; k < 3; k++) {
            cd->methods = xrealloc(cd->methods, (size_t)(cd->nmethods + 1) * sizeof(MethodDecl));
            MethodDecl *em = &cd->methods[cd->nmethods++]; memset(em, 0, sizeof(MethodDecl));
            em->name = xstrdup(mnames[k]);
            em->ret_ty = (k < 2) ? make_class_type("java/lang/String") : make_prim_type(TY_INT);
            em->is_public = true;
            Stmt *ret = xcalloc(1, sizeof(Stmt)); ret->kind = STMT_RETURN;
            Expr *id = xcalloc(1, sizeof(Expr)); id->kind = EXPR_IDENT; id->u.sval = xstrdup(k < 2 ? "$name" : "$ordinal");
            ret->u.ret.expr = id;
            em->body = ret;
        }
    }
}

bool generate_unit(CompilationUnit *cu, CompilationUnit **all_units, int nunits) {
    for (int ci = 0; ci < cu->nclasses; ci++) {
        ClassDecl *cd = &cu->classes[ci];
        char iname[512];
        if (cu->package_name && cu->package_name[0]) {
            snprintf(iname, sizeof(iname), "%s/%s", cu->package_name, cd->name);
            for (char *p = iname; *p; p++) if (*p == '.') *p = '/';
        } else {
            snprintf(iname, sizeof(iname), "%s", cd->name);
        }

        synthesize_record_and_enum(cd, iname);

        Codegen g;
        memset(&g, 0, sizeof(g));
        g.cu = cu; g.all_units = all_units; g.nunits = nunits; g.cls_idx = ci;
        g.internal_name = xstrdup(iname);

        /* Non-static inner class: add synthetic this$0 field and prepend outer param to constructors */
        if (cd->outer_name && !cd->is_static_nested && !cd->is_interface && !cd->is_enum && !cd->is_record && !cd->is_anonymous) {
            char *outer_iname = resolve_class_name(&g, cd->outer_name);
            Type *outer_ty = make_class_type(outer_iname);
            cd->fields = xrealloc(cd->fields, (size_t)(cd->nfields + 1) * sizeof(FieldDecl));
            FieldDecl *tf = &cd->fields[cd->nfields++];
            memset(tf, 0, sizeof(FieldDecl));
            tf->name = xstrdup("this$0"); tf->ty = outer_ty;
            tf->is_private = true; tf->is_final = true;

            bool had_ctor = false;
            for (int mi = 0; mi < cd->nmethods; mi++) {
                if (cd->methods[mi].is_ctor) {
                    had_ctor = true;
                    MethodDecl *cm = &cd->methods[mi];
                    Param *np = xmalloc((size_t)(cm->nparams + 1) * sizeof(Param));
                    np[0].name = xstrdup("$outer"); np[0].ty = outer_ty; np[0].is_varargs = false;
                    for (int k = 0; k < cm->nparams; k++) np[k + 1] = cm->params[k];
                    free(cm->params);
                    cm->params = np; cm->nparams++;
                }
            }
            if (!had_ctor) {
                cd->methods = xrealloc(cd->methods, (size_t)(cd->nmethods + 1) * sizeof(MethodDecl));
                MethodDecl *dc = &cd->methods[cd->nmethods++];
                memset(dc, 0, sizeof(MethodDecl));
                dc->name = xstrdup("<init>"); dc->ret_ty = make_prim_type(TY_VOID);
                dc->is_public = cd->is_public; dc->is_ctor = true;
                dc->params = xcalloc(1, sizeof(Param)); dc->nparams = 1;
                dc->params[0].name = xstrdup("$outer"); dc->params[0].ty = outer_ty;
                dc->body = xcalloc(1, sizeof(Stmt)); dc->body->kind = STMT_BLOCK;
            }
            /* Assign this.this$0 = $outer in each constructor */
            for (int mi = 0; mi < cd->nmethods; mi++) {
                if (cd->methods[mi].is_ctor) {
                    MethodDecl *cm = &cd->methods[mi];
                    Stmt *nb = xcalloc(1, sizeof(Stmt)); nb->kind = STMT_BLOCK;
                    nb->u.block.stmts = xcalloc(2, sizeof(Stmt *));
                    Expr *th = xcalloc(1, sizeof(Expr)); th->kind = EXPR_THIS;
                    Expr *lhs = xcalloc(1, sizeof(Expr)); lhs->kind = EXPR_MEMBER;
                    lhs->u.mem.obj = th; lhs->u.mem.field = xstrdup("this$0");
                    Expr *rhs = xcalloc(1, sizeof(Expr)); rhs->kind = EXPR_IDENT; rhs->u.sval = xstrdup("$outer");
                    Expr *as = xcalloc(1, sizeof(Expr)); as->kind = EXPR_ASSIGN; as->u.bin.op = TOK_EQ;
                    as->u.bin.lhs = lhs; as->u.bin.rhs = rhs;
                    Stmt *es = xcalloc(1, sizeof(Stmt)); es->kind = STMT_EXPR; es->u.expr.expr = as;
                    nb->u.block.stmts[0] = es;
                    nb->u.block.stmts[1] = cm->body;
                    nb->u.block.nstmts = 2;
                    cm->body = nb;
                }
            }
        }
        g.super_internal = cd->super_name ? resolve_class_name(&g, cd->super_name) : xstrdup("java/lang/Object");
        cp_init(&g.cp);

        uint16_t this_cp = cp_class(&g.cp, g.internal_name);
        uint16_t super_cp = cp_class(&g.cp, g.super_internal);

        Buf fields_buf; buf_init(&fields_buf);
        bool need_clinit = false;
        for (int fi = 0; fi < cd->nfields; fi++) {
            FieldDecl *fd = &cd->fields[fi];
            if (fd->is_static && fd->init) need_clinit = true;
            uint16_t fflags = 0;
            if (fd->is_public) fflags |= 0x0001;
            if (fd->is_private && cu->nclasses <= 1) fflags |= 0x0002;
            if (fd->is_protected) fflags |= 0x0004;
            if (fd->is_static) fflags |= 0x0008;
            if (fd->is_final) fflags |= 0x0010;
            Type *fty = resolve_type(&g, fd->ty);
            char fdesc[128]; type_to_descriptor(fty, fdesc, sizeof(fdesc));
            buf_u2(&fields_buf, fflags);
            buf_u2(&fields_buf, cp_utf8(&g.cp, fd->name));
            buf_u2(&fields_buf, cp_utf8(&g.cp, fdesc));
            buf_u2(&fields_buf, 0);
        }

        /* Check if Java 25 zero-arg main() exists without main(String[] args) */
        bool has_std_main = false, has_zero_main = false, zero_main_static = false;
        for (int mi = 0; mi < cd->nmethods; mi++) {
            MethodDecl *m = &cd->methods[mi];
            if (strcmp(m->name, "main") == 0) {
                if (m->nparams == 1 && m->is_static) has_std_main = true;
                else if (m->nparams == 0) { has_zero_main = true; zero_main_static = m->is_static; }
            }
        }

        Buf methods_buf; buf_init(&methods_buf);
        int nmethods_out = 0;
        bool has_ctor = false;
        for (int mi = 0; mi < cu->classes[ci].nmethods; mi++) {
            if (cu->classes[ci].methods[mi].is_ctor) has_ctor = true;
            MethodDecl mcopy = cu->classes[ci].methods[mi];
            emit_method(&g, &mcopy, &methods_buf, &nmethods_out);
        }

        if (!has_ctor && !cd->is_interface) {
            MethodDecl def_ctor;
            memset(&def_ctor, 0, sizeof(def_ctor));
            def_ctor.name = "<init>";
            def_ctor.ret_ty = make_prim_type(TY_VOID);
            def_ctor.is_public = cd->is_public;
            def_ctor.is_ctor = true;
            def_ctor.body = xcalloc(1, sizeof(Stmt));
            def_ctor.body->kind = STMT_BLOCK;
            emit_method(&g, &def_ctor, &methods_buf, &nmethods_out);
        }

        /* Java 25 JEP 512 bridge: public static void main(String[] args) -> main() */
        if (has_zero_main && !has_std_main) {
            MethodDecl bridge;
            memset(&bridge, 0, sizeof(bridge));
            bridge.name = "main";
            bridge.ret_ty = make_prim_type(TY_VOID);
            bridge.is_public = true; bridge.is_static = true;
            bridge.params = xcalloc(1, sizeof(Param));
            bridge.params[0].ty = make_array_type(make_class_type("java/lang/String"), 1);
            bridge.params[0].name = "args";
            bridge.nparams = 1;

            Expr *call = xcalloc(1, sizeof(Expr)); call->kind = EXPR_CALL;
            if (zero_main_static) {
                Expr *id = xcalloc(1, sizeof(Expr)); id->kind = EXPR_IDENT; id->u.sval = "main";
                call->u.call.callee = id;
            } else {
                Expr *nw = xcalloc(1, sizeof(Expr)); nw->kind = EXPR_NEW; nw->u.new_obj.new_ty = make_class_type(g.internal_name);
                Expr *mem = xcalloc(1, sizeof(Expr)); mem->kind = EXPR_MEMBER; mem->u.mem.obj = nw; mem->u.mem.field = "main";
                call->u.call.callee = mem;
            }
            Stmt *es = xcalloc(1, sizeof(Stmt)); es->kind = STMT_EXPR; es->u.expr.expr = call;
            bridge.body = es;
            emit_method(&g, &bridge, &methods_buf, &nmethods_out);
        }

        if (need_clinit) {
            MethodDecl clinit;
            memset(&clinit, 0, sizeof(clinit));
            clinit.name = "<clinit>";
            clinit.ret_ty = make_prim_type(TY_VOID);
            clinit.is_static = true;
            Stmt *blk = xcalloc(1, sizeof(Stmt));
            blk->kind = STMT_BLOCK;
            blk->u.block.stmts = xmalloc((size_t)cd->nfields * sizeof(Stmt *));
            for (int fi = 0; fi < cd->nfields; fi++) {
                FieldDecl *fd = &cd->fields[fi];
                if (fd->is_static && fd->init) {
                    Expr *id = xcalloc(1, sizeof(Expr));
                    id->kind = EXPR_IDENT; id->u.sval = fd->name; id->line = fd->line;
                    Expr *as = xcalloc(1, sizeof(Expr));
                    as->kind = EXPR_ASSIGN; as->u.bin.op = TOK_EQ;
                    as->u.bin.lhs = id; as->u.bin.rhs = fd->init; as->line = fd->line;
                    Stmt *es = xcalloc(1, sizeof(Stmt));
                    es->kind = STMT_EXPR; es->u.expr.expr = as; es->line = fd->line;
                    blk->u.block.stmts[blk->u.block.nstmts++] = es;
                }
            }
            clinit.body = blk;
            emit_method(&g, &clinit, &methods_buf, &nmethods_out);
        }

        cd = &cu->classes[ci];
        uint16_t src_attr_cp = 0, src_file_cp = 0;
        if (g_opts.debug_info) {
            const char *base = strrchr(cu->filename, '/');
            base = base ? base + 1 : cu->filename;
            src_attr_cp = cp_utf8(&g.cp, "SourceFile");
            src_file_cp = cp_utf8(&g.cp, base);
        }

        /* Interface class entries must be in the constant pool BEFORE it is serialized. */
        uint16_t *iface_cps = xcalloc((size_t)(cd->ninterfaces ? cd->ninterfaces : 1), sizeof(uint16_t));
        for (int ii = 0; ii < cd->ninterfaces; ii++)
            iface_cps[ii] = cp_class(&g.cp, resolve_class_name(&g, cd->interfaces[ii]));

        Buf out; buf_init(&out);
        buf_u4(&out, 0xCAFEBABE);
        buf_u2(&out, 0);
        buf_u2(&out, (uint16_t)g_opts.major_version);
        cp_write(&g.cp, &out);

        uint16_t cflags = cd->is_interface ? 0 : 0x0020;
        if (cd->is_public) cflags |= 0x0001;
        if (cd->is_final) cflags |= 0x0010;
        if (cd->is_interface) cflags |= 0x0200;
        if (cd->is_abstract) cflags |= 0x0400;
        if (cd->is_synthetic) cflags |= 0x1000;
        buf_u2(&out, cflags);
        buf_u2(&out, this_cp);
        buf_u2(&out, super_cp);

        buf_u2(&out, (uint16_t)cd->ninterfaces);
        for (int ii = 0; ii < cd->ninterfaces; ii++) buf_u2(&out, iface_cps[ii]);
        free(iface_cps);

        buf_u2(&out, (uint16_t)cd->nfields);
        buf_bytes(&out, fields_buf.data, fields_buf.len);

        buf_u2(&out, (uint16_t)nmethods_out);
        buf_bytes(&out, methods_buf.data, methods_buf.len);

        if (g_opts.debug_info) {
            buf_u2(&out, 1);
            buf_u2(&out, src_attr_cp);
            buf_u4(&out, 2);
            buf_u2(&out, src_file_cp);
        } else {
            buf_u2(&out, 0);
        }

        char out_path[1024];
        const char *dir = g_opts.out_dir;
        if (!dir) {
            const char *slash = strrchr(cu->filename, '/');
            if (slash) {
                size_t dlen = (size_t)(slash - cu->filename);
                snprintf(out_path, sizeof(out_path), "%.*s/%s.class", (int)dlen, cu->filename, cd->name);
            } else {
                snprintf(out_path, sizeof(out_path), "%s.class", cd->name);
            }
        } else {
            snprintf(out_path, sizeof(out_path), "%s/%s.class", dir, g.internal_name);
            char *last_slash = strrchr(out_path, '/');
            if (last_slash) {
                *last_slash = '\0'; mkdir_p(out_path); *last_slash = '/';
            }
        }

        FILE *f = fopen(out_path, "wb");
        if (!f) {
            compile_error(cu->filename, cd->line, "cannot write %s: %s", out_path, strerror(errno));
            return false;
        }
        fwrite(out.data, 1, (size_t)out.len, f);
        fclose(f);
        if (g_opts.verbose) printf("[wrote %s (%d bytes)]\n", out_path, out.len);

        free(out.data);
        free(fields_buf.data);
        free(methods_buf.data);
    }
    return true;
}
