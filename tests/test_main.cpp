#include "check.hpp"

std::vector<TestCase>& tests() { static std::vector<TestCase> t; return t; }
int g_failures = 0;
long g_checks = 0;

int main() {
    for (auto& t : tests()) {
        int before = g_failures;
        t.fn();
        std::printf("%s %s\n", g_failures == before ? "ok  " : "FAIL", t.name);
    }
    std::printf("%zu tests, %ld checks, %d failures\n", tests().size(), g_checks, g_failures);
    return g_failures ? 1 : 0;
}
