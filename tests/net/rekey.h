// Commands of tests/net for tests/rekey.py
#pragma once
void do_rekey(char **argument, int count);   // prepare | once group | once pair | every ms group | every ms pair | count
void do_events(char **argument, int count);  // what the Wi-Fi firmware has told since the last time
