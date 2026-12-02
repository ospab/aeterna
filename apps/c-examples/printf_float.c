/* SPDX-License-Identifier: AGPL-3.0-only */
#include <stdio.h>
#include <stdlib.h>
#include <math.h>
#include <float.h>

int main(void)
{
    double pi = 3.14159265358979323846;
    printf("pi        = %f\n", pi);
    printf("pi %%.10f  = %.10f\n", pi);
    printf("pi %%e     = %e\n", pi);
    printf("pi %%g     = %g, 1e-5 %%g = %g, 1e20 %%g = %g\n", pi, 1e-5, 1e20);
    printf("width     = [%10.3f] [%-10.2f] [%+.1f]\n", pi, pi, pi);
    printf("float     = %f, long double = %Lf\n", 1.5f, 2.25L);
    printf("DBL_MAX   = %e, DBL_EPSILON = %e\n", DBL_MAX, DBL_EPSILON);
    printf("sqrt(2)   = %.15f\n", sqrt(2.0));
    printf("sin(1)    = %.15f, cos(1) = %.15f\n", sin(1.0), cos(1.0));
    printf("exp(1)    = %.15f, log(10) = %.15f\n", exp(1.0), log(10.0));
    printf("pow(2,0.5)= %.15f, atan2(1,1)*4 = %.15f\n", pow(2.0, 0.5), atan2(1.0, 1.0) * 4);
    printf("1.0/3.0   = %.17g\n", 1.0 / 3.0);
    printf("inf / nan = %f / %f\n", HUGE_VAL, nan(""));
    printf("int       = %d %5d %-5d| %05d %x %X %o %c %s\n", 42, 42, 42, 42, 255, 255, 8, 'Z', "str");
    printf("long      = %ld %lld %zu\n", -1234567890123L, 9223372036854775807LL, sizeof(long double));
    printf("strtod    = %.3f\n", strtod("2.718281828", NULL));
    printf("atof/atoi = %.2f %d\n", atof("12.5"), atoi("-77"));
    double sum = 0;
    for (int i = 1; i <= 1000; i++) sum += 1.0 / i;
    printf("H(1000)   = %.12f\n", sum);
    return 0;
}
