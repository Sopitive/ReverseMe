// check-refs fixture for reach_tag_test.exe. tests/cli_regress.sh names 0x25D00 rmcr_alpha
// and 0x25D30 rmcr_beta in its scratch store, then expects one verdict per line below.
void a();   // rmcr_alpha @0x25D00                 OK
void b();   // rmcr_alpha @ 0x140025D60            MOVED (the name is at 0x25D00)
// 0x25D30 rmcr_gamma                               WRONG (0x25D30 is rmcr_beta)
void c();   // rmcr_delta (0x25D10)                NOT-A-FUNCTION (inside rmcr_alpha)
void d();   // see sub_140025DC0                    OK (a function start)
