// Minimal test registry -- no external framework needed.
#pragma once
#include <cstdio>
#include <functional>
#include <vector>

struct TestCase { const char* name; std::function<void()> fn; };
std::vector<TestCase>& tests();
extern int g_failures;
extern long g_checks;

struct Registrar { Registrar(const char* n, std::function<void()> f) { tests().push_back({n, std::move(f)}); } };
#define TEST(name) static void name(); static Registrar reg_##name(#name, name); static void name()
#define CHECK(cond) do { ++g_checks; if (!(cond)) { ++g_failures; \
    std::fprintf(stderr, "  FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); } } while (0)
