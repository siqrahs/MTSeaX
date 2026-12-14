#ifndef MTSEAX_ENGINE_JSI_H
#define MTSEAX_ENGINE_JSI_H

#ifdef __cplusplus
extern "C" {
#endif

bool mtseax_initialize(const char* config_json);
const char* mtseax_compute(const char* request_json);
const char* mtseax_get_info();
bool mtseax_shutdown();
void mtseax_free_string(char* ptr);

#ifdef __cplusplus
}
#endif

namespace mtseax {
void install(facebook::jsi::Runtime& rt);
}

#endif // MTSEAX_ENGINE_JSI_H
