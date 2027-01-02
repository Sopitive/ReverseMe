/* truthbench: strings, varargs, a lexer/evaluator and a bytecode VM (Apache-2.0, Sopitive / ReverseMe). */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include "tb.h"

size_t tb_strlen(const char *s)
{
    const char *p = s;
    while (*p) p++;
    return (size_t)(p - s);
}

int tb_strcmp_ci(const char *a, const char *b)
{
    for (;; a++, b++) {
        int ca = tolower((unsigned char)*a), cb = tolower((unsigned char)*b);
        if (ca != cb) return ca - cb;
        if (!ca) return 0;
    }
}

char *tb_strdup_upper(const char *s)
{
    size_t n = tb_strlen(s);
    char *r = (char *)malloc(n + 1);
    if (!r) return NULL;
    for (size_t i = 0; i < n; i++)
        r[i] = (char)toupper((unsigned char)s[i]);
    r[n] = 0;
    return r;
}

int tb_atoi(const char *s, int *ok)
{
    long long v = 0;
    int neg = 0, digits = 0;
    while (*s == ' ' || *s == '\t') s++;
    if (*s == '-' || *s == '+') neg = *s++ == '-';
    while (*s >= '0' && *s <= '9') {
        v = v * 10 + (*s++ - '0');
        digits++;
        if (v > 2147483648LL) break;
    }
    if (ok) *ok = digits > 0 && *s == 0 && v <= (neg ? 2147483648LL : 2147483647LL);
    return (int)(neg ? -v : v);
}

size_t tb_utf8_encode(uint32_t cp, char *out)
{
    if (cp < 0x80) { out[0] = (char)cp; return 1; }
    if (cp < 0x800) {
        out[0] = (char)(0xC0 | (cp >> 6));
        out[1] = (char)(0x80 | (cp & 0x3F));
        return 2;
    }
    if (cp < 0x10000) {
        if (cp >= 0xD800 && cp <= 0xDFFF) return 0;
        out[0] = (char)(0xE0 | (cp >> 12));
        out[1] = (char)(0x80 | ((cp >> 6) & 0x3F));
        out[2] = (char)(0x80 | (cp & 0x3F));
        return 3;
    }
    if (cp > 0x10FFFF) return 0;
    out[0] = (char)(0xF0 | (cp >> 18));
    out[1] = (char)(0x80 | ((cp >> 12) & 0x3F));
    out[2] = (char)(0x80 | ((cp >> 6) & 0x3F));
    out[3] = (char)(0x80 | (cp & 0x3F));
    return 4;
}

int tb_utf8_decode(const char *s, uint32_t *cp)
{
    const unsigned char *u = (const unsigned char *)s;
    int n;
    uint32_t c;
    if (u[0] < 0x80) { *cp = u[0]; return 1; }
    else if ((u[0] & 0xE0) == 0xC0) { n = 2; c = u[0] & 0x1F; }
    else if ((u[0] & 0xF0) == 0xE0) { n = 3; c = u[0] & 0x0F; }
    else if ((u[0] & 0xF8) == 0xF0) { n = 4; c = u[0] & 0x07; }
    else return -1;
    for (int i = 1; i < n; i++) {
        if ((u[i] & 0xC0) != 0x80) return -1;
        c = (c << 6) | (u[i] & 0x3F);
    }
    *cp = c;
    return n;
}

size_t tb_split(const char *s, char sep, const char **parts, size_t *lens, size_t max)
{
    size_t n = 0;
    const char *start = s;
    for (;; s++) {
        if (*s == sep || *s == 0) {
            if (n < max) {
                parts[n] = start;
                lens[n] = (size_t)(s - start);
            }
            n++;
            if (*s == 0) break;
            start = s + 1;
        }
    }
    return n;
}

int tb_vformat(char *buf, size_t cap, const char *fmt, va_list ap)
{
    int r = vsnprintf(buf, cap, fmt, ap);
    if (r < 0 && cap) buf[0] = 0;
    return r;
}

int tb_format(char *buf, size_t cap, const char *fmt, ...)
{
    va_list ap;
    va_start(ap, fmt);
    int r = tb_vformat(buf, cap, fmt, ap);
    va_end(ap);
    return r;
}

int tb_sum_ints(int count, ...)
{
    va_list ap;
    int s = 0;
    va_start(ap, count);
    while (count-- > 0)
        s += va_arg(ap, int);
    va_end(ap);
    return s;
}

double tb_avg_doubles(int count, ...)
{
    va_list ap;
    double s = 0.0;
    if (count <= 0) return 0.0;
    va_start(ap, count);
    for (int i = 0; i < count; i++)
        s += va_arg(ap, double);
    va_end(ap);
    return s / count;
}

void tb_lex_init(tb_lexer *lx, const char *src)
{
    memset(lx, 0, sizeof *lx);
    lx->src = src;
}

enum tb_tok tb_lex_next(tb_lexer *lx)
{
    const char *s = lx->src;
    while (s[lx->pos] == ' ' || s[lx->pos] == '\t' || s[lx->pos] == '\n') lx->pos++;
    char c = s[lx->pos];
    if (c == 0) return lx->tok = TK_EOF;
    if (isdigit((unsigned char)c) || c == '.') {
        char *end;
        lx->num = strtod(s + lx->pos, &end);
        lx->pos = (size_t)(end - s);
        return lx->tok = TK_NUM;
    }
    if (isalpha((unsigned char)c) || c == '_') {
        size_t n = 0;
        while (isalnum((unsigned char)s[lx->pos]) || s[lx->pos] == '_') {
            if (n + 1 < sizeof lx->ident) lx->ident[n++] = s[lx->pos];
            lx->pos++;
        }
        lx->ident[n] = 0;
        return lx->tok = TK_IDENT;
    }
    lx->pos++;
    switch (c) {
    case '+': return lx->tok = TK_PLUS;
    case '-': return lx->tok = TK_MINUS;
    case '*': return lx->tok = TK_STAR;
    case '/': return lx->tok = TK_SLASH;
    case '(': return lx->tok = TK_LPAREN;
    case ')': return lx->tok = TK_RPAREN;
    case ',': return lx->tok = TK_COMMA;
    default: return lx->tok = TK_ERR;
    }
}

static double parse_expr(tb_lexer *lx, int *err);

static double parse_atom(tb_lexer *lx, int *err)
{
    double v;
    switch (lx->tok) {
    case TK_NUM:
        v = lx->num;
        tb_lex_next(lx);
        return v;
    case TK_MINUS:
        tb_lex_next(lx);
        return -parse_atom(lx, err);
    case TK_LPAREN:
        tb_lex_next(lx);
        v = parse_expr(lx, err);
        if (lx->tok != TK_RPAREN) *err = 1;
        else tb_lex_next(lx);
        return v;
    case TK_IDENT:
        v = strcmp(lx->ident, "pi") == 0 ? 3.14159265358979 : 0.0;
        if (v == 0.0) *err = 2;
        tb_lex_next(lx);
        return v;
    default:
        *err = 3;
        return 0.0;
    }
}

static double parse_term(tb_lexer *lx, int *err)
{
    double v = parse_atom(lx, err);
    while (!*err && (lx->tok == TK_STAR || lx->tok == TK_SLASH)) {
        enum tb_tok op = lx->tok;
        tb_lex_next(lx);
        double r = parse_atom(lx, err);
        if (op == TK_STAR) v *= r;
        else if (r == 0.0) *err = 4;
        else v /= r;
    }
    return v;
}

static double parse_expr(tb_lexer *lx, int *err)
{
    double v = parse_term(lx, err);
    while (!*err && (lx->tok == TK_PLUS || lx->tok == TK_MINUS)) {
        enum tb_tok op = lx->tok;
        tb_lex_next(lx);
        double r = parse_term(lx, err);
        v = op == TK_PLUS ? v + r : v - r;
    }
    return v;
}

double tb_eval_expr(const char *src, int *err)
{
    tb_lexer lx;
    int e = 0;
    tb_lex_init(&lx, src);
    tb_lex_next(&lx);
    double v = parse_expr(&lx, &e);
    if (!e && lx.tok != TK_EOF) e = 5;
    if (err) *err = e;
    return e ? 0.0 : v;
}

enum { OP_HALT, OP_PUSH, OP_POP, OP_ADD, OP_SUB, OP_MUL, OP_DIV, OP_DUP,
       OP_SWAP, OP_JZ, OP_JMP, OP_LT, OP_NEG, OP_PRINT };

int tb_vm_run(const uint8_t *code, size_t n, int64_t *stack, int cap)
{
    int sp = 0;
    size_t pc = 0;
    long steps = 0;
    while (pc < n) {
        if (++steps > 100000) return -2;
        uint8_t op = code[pc++];
        switch (op) {
        case OP_HALT: return sp;
        case OP_PUSH:
            if (sp >= cap || pc + 4 > n) return -1;
            stack[sp++] = (int32_t)(code[pc] | code[pc + 1] << 8 | code[pc + 2] << 16 | (uint32_t)code[pc + 3] << 24);
            pc += 4;
            break;
        case OP_POP: if (sp < 1) return -1; sp--; break;
        case OP_ADD: if (sp < 2) return -1; stack[sp - 2] += stack[sp - 1]; sp--; break;
        case OP_SUB: if (sp < 2) return -1; stack[sp - 2] -= stack[sp - 1]; sp--; break;
        case OP_MUL: if (sp < 2) return -1; stack[sp - 2] *= stack[sp - 1]; sp--; break;
        case OP_DIV:
            if (sp < 2 || stack[sp - 1] == 0) return -1;
            stack[sp - 2] /= stack[sp - 1]; sp--;
            break;
        case OP_DUP: if (sp < 1 || sp >= cap) return -1; stack[sp] = stack[sp - 1]; sp++; break;
        case OP_SWAP: {
            if (sp < 2) return -1;
            int64_t t = stack[sp - 1]; stack[sp - 1] = stack[sp - 2]; stack[sp - 2] = t;
            break;
        }
        case OP_JZ:
            if (sp < 1 || pc >= n) return -1;
            if (stack[--sp] == 0) pc = code[pc];
            else pc++;
            break;
        case OP_JMP: if (pc >= n) return -1; pc = code[pc]; break;
        case OP_LT: if (sp < 2) return -1; stack[sp - 2] = stack[sp - 2] < stack[sp - 1]; sp--; break;
        case OP_NEG: if (sp < 1) return -1; stack[sp - 1] = -stack[sp - 1]; break;
        case OP_PRINT: if (sp < 1) return -1; printf("%lld\n", (long long)stack[sp - 1]); break;
        default: return -3;
        }
    }
    return sp;
}

const char *tb_tok_name(enum tb_tok t)
{
    switch (t) {
    case TK_EOF: return "eof";
    case TK_NUM: return "number";
    case TK_IDENT: return "identifier";
    case TK_PLUS: return "'+'";
    case TK_MINUS: return "'-'";
    case TK_STAR: return "'*'";
    case TK_SLASH: return "'/'";
    case TK_LPAREN: return "'('";
    case TK_RPAREN: return "')'";
    case TK_COMMA: return "','";
    default: return "error";
    }
}

int tb_classify_char(int c)
{
    if (c >= 'a' && c <= 'z') return 1;
    if (c >= 'A' && c <= 'Z') return 2;
    if (c >= '0' && c <= '9') return 3;
    switch (c) {
    case ' ': case '\t': case '\r': case '\n': return 4;
    case '.': case ',': case ';': case ':': case '!': case '?': return 5;
    default: return c < 32 ? 6 : 0;
    }
}

int tb_month_days(int month, int year)
{
    static const int days[12] = { 31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31 };
    if (month < 1 || month > 12) return -1;
    if (month == 2 && ((year % 4 == 0 && year % 100 != 0) || year % 400 == 0)) return 29;
    return days[month - 1];
}

const char *tb_weekday_name(int d)
{
    static const char *const names[] = { "Sunday", "Monday", "Tuesday", "Wednesday",
                                         "Thursday", "Friday", "Saturday" };
    return (d >= 0 && d < 7) ? names[d] : "invalid";
}

static int roman_value(char c)
{
    switch (c) {
    case 'I': return 1;   case 'V': return 5;   case 'X': return 10;
    case 'L': return 50;  case 'C': return 100; case 'D': return 500;
    case 'M': return 1000;
    default: return 0;
    }
}

int tb_roman_to_int(const char *s)
{
    int total = 0;
    for (; *s; s++) {
        int v = roman_value(*s), nx = roman_value(s[1]);
        if (!v) return -1;
        total += v < nx ? -v : v;
    }
    return total;
}

size_t tb_int_to_roman(int v, char *out)
{
    static const int vals[] = { 1000, 900, 500, 400, 100, 90, 50, 40, 10, 9, 5, 4, 1 };
    static const char *const syms[] = { "M", "CM", "D", "CD", "C", "XC", "L", "XL", "X", "IX", "V", "IV", "I" };
    size_t n = 0;
    if (v <= 0 || v >= 4000) { out[0] = 0; return 0; }
    for (int i = 0; i < 13; i++)
        while (v >= vals[i]) {
            for (const char *p = syms[i]; *p; p++) out[n++] = *p;
            v -= vals[i];
        }
    out[n] = 0;
    return n;
}

void tb_caesar(char *s, int shift)
{
    shift = ((shift % 26) + 26) % 26;
    for (; *s; s++) {
        if (*s >= 'a' && *s <= 'z') *s = (char)('a' + (*s - 'a' + shift) % 26);
        else if (*s >= 'A' && *s <= 'Z') *s = (char)('A' + (*s - 'A' + shift) % 26);
    }
}

int tb_levenshtein(const char *a, const char *b)
{
    size_t la = tb_strlen(a), lb = tb_strlen(b);
    int *row = (int *)malloc((lb + 1) * sizeof(int));
    if (!row) return -1;
    for (size_t j = 0; j <= lb; j++) row[j] = (int)j;
    for (size_t i = 1; i <= la; i++) {
        int prev = row[0];
        row[0] = (int)i;
        for (size_t j = 1; j <= lb; j++) {
            int cur = row[j];
            int cost = a[i - 1] == b[j - 1] ? 0 : 1;
            int best = prev + cost;
            if (row[j] + 1 < best) best = row[j] + 1;
            if (row[j - 1] + 1 < best) best = row[j - 1] + 1;
            row[j] = best;
            prev = cur;
        }
    }
    int r = row[lb];
    free(row);
    return r;
}

int tb_match_glob(const char *pat, const char *s)
{
    const char *star = NULL, *mark = NULL;
    while (*s) {
        if (*pat == '?' || *pat == *s) { pat++; s++; }
        else if (*pat == '*') { star = pat++; mark = s; }
        else if (star) { pat = star + 1; s = ++mark; }
        else return 0;
    }
    while (*pat == '*') pat++;
    return *pat == 0;
}
