#include <limits.h>
#include <stdio.h>

int score(int x, int y);

int main(void)
{
    const int first = score(4, 5);
    const int second = score(-4, 5);
    const int third = score(INT_MAX, 1);
    printf("%d %d %d\n", first, second, third);
    return first != 26 || second != -14 || third != INT_MAX - 2;
}
