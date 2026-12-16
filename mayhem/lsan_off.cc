// Leaks are not the bug class this integration fuzzes for: turn LeakSanitizer off at build time.
extern "C" int __lsan_is_turned_off() { return 1; }
