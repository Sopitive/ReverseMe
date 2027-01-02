/* truthbench: float and double math (Apache-2.0, Sopitive / ReverseMe). */
#include <math.h>
#include <float.h>
#include "tb.h"

float tb_vec3_dot(const tb_vec3 *a, const tb_vec3 *b)
{
    return a->x * b->x + a->y * b->y + a->z * b->z;
}

void tb_vec3_cross(tb_vec3 *out, const tb_vec3 *a, const tb_vec3 *b)
{
    tb_vec3 r;
    r.x = a->y * b->z - a->z * b->y;
    r.y = a->z * b->x - a->x * b->z;
    r.z = a->x * b->y - a->y * b->x;
    *out = r;
}

float tb_vec3_normalize(tb_vec3 *v)
{
    float len = sqrtf(tb_vec3_dot(v, v));
    if (len > 1e-6f) {
        float inv = 1.0f / len;
        v->x *= inv; v->y *= inv; v->z *= inv;
    }
    return len;
}

void tb_mat3_mul(tb_mat3 *out, const tb_mat3 *a, const tb_mat3 *b)
{
    tb_mat3 r;
    for (int i = 0; i < 3; i++)
        for (int j = 0; j < 3; j++) {
            float s = 0.0f;
            for (int k = 0; k < 3; k++)
                s += a->m[i][k] * b->m[k][j];
            r.m[i][j] = s;
        }
    *out = r;
}

void tb_mat3_apply(tb_vec3 *out, const tb_mat3 *m, const tb_vec3 *v)
{
    out->x = m->m[0][0] * v->x + m->m[0][1] * v->y + m->m[0][2] * v->z;
    out->y = m->m[1][0] * v->x + m->m[1][1] * v->y + m->m[1][2] * v->z;
    out->z = m->m[2][0] * v->x + m->m[2][1] * v->y + m->m[2][2] * v->z;
}

float tb_mat3_det(const tb_mat3 *m)
{
    return m->m[0][0] * (m->m[1][1] * m->m[2][2] - m->m[1][2] * m->m[2][1])
         - m->m[0][1] * (m->m[1][0] * m->m[2][2] - m->m[1][2] * m->m[2][0])
         + m->m[0][2] * (m->m[1][0] * m->m[2][1] - m->m[1][1] * m->m[2][0]);
}

double tb_horner(const double *coef, int n, double x)
{
    double r = 0.0;
    for (int i = n - 1; i >= 0; i--)
        r = r * x + coef[i];
    return r;
}

double tb_newton_sqrt(double x)
{
    if (x <= 0.0) return 0.0;
    double g = x > 1.0 ? x / 2.0 : 1.0;
    for (int i = 0; i < 40; i++) {
        double n = 0.5 * (g + x / g);
        if (fabs(n - g) < 1e-12 * g) return n;
        g = n;
    }
    return g;
}

double tb_simpson(double (*f)(double), double a, double b, int n)
{
    if (n < 2) n = 2;
    if (n & 1) n++;
    double h = (b - a) / n, s = f(a) + f(b);
    for (int i = 1; i < n; i++)
        s += f(a + i * h) * ((i & 1) ? 4.0 : 2.0);
    return s * h / 3.0;
}

void tb_stats_compute(tb_stats *s, const double *v, int n)
{
    s->n = n;
    s->mean = s->var = 0.0;
    s->min = DBL_MAX;
    s->max = -DBL_MAX;
    if (n <= 0) return;
    double m = 0.0, m2 = 0.0;
    for (int i = 0; i < n; i++) {
        double d = v[i] - m;
        m += d / (i + 1);
        m2 += d * (v[i] - m);
        if (v[i] < s->min) s->min = v[i];
        if (v[i] > s->max) s->max = v[i];
    }
    s->mean = m;
    s->var = n > 1 ? m2 / (n - 1) : 0.0;
}

float tb_lerp(float a, float b, float t)
{
    return a + (b - a) * t;
}

float tb_clampf(float v, float lo, float hi)
{
    return v < lo ? lo : (v > hi ? hi : v);
}

double tb_dist2(double x0, double y0, double x1, double y1)
{
    double dx = x1 - x0, dy = y1 - y0;
    return dx * dx + dy * dy;
}

int tb_float_classify(double d)
{
    if (d != d) return 0;
    if (d == 0.0) return 1;
    if (d > DBL_MAX || d < -DBL_MAX) return 2;
    if (fabs(d) < DBL_MIN) return 3;
    return 4;
}

float tb_smoothstep(float e0, float e1, float x)
{
    float t = tb_clampf((x - e0) / (e1 - e0), 0.0f, 1.0f);
    return t * t * (3.0f - 2.0f * t);
}

int tb_round_half_even(double d)
{
    double f = floor(d), r = d - f;
    int i = (int)f;
    if (r > 0.5) return i + 1;
    if (r < 0.5) return i;
    return (i & 1) ? i + 1 : i;
}
