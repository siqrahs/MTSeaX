#include <jsi/jsi.h>
#include <string>
#include <memory>

using namespace facebook::jsi;

extern "C" {
  bool mtseax_initialize(const char* config_json);
  const char* mtseax_compute(const char* request_json);
  const char* mtseax_get_info();
  bool mtseax_shutdown();
  void mtseax_free_string(char* ptr);
}

namespace mtseax {

class MtseaxEngineJSI : public HostObject {
public:
  MtseaxEngineJSI() {}
  ~MtseaxEngineJSI() {}

  Value get(Runtime& rt, const PropNameID& name) override {
    auto propName = name.utf8(rt);
    
    if (propName == "initialize") {
      return Function::createFromHostFunction(
        rt,
        PropNameID::forAscii(rt, "initialize"),
        1,
        [](Runtime& rt, const Value& thisVal, const Value* args, size_t count) -> Value {
          if (count < 1 || !args[0].isString()) {
            return Value(false);
          }
          std::string config = args[0].asString(rt).utf8(rt);
          bool result = mtseax_initialize(config.c_str());
          return Value(result);
        }
      );
    }
    
    if (propName == "compute") {
      return Function::createFromHostFunction(
        rt,
        PropNameID::forAscii(rt, "compute"),
        1,
        [](Runtime& rt, const Value& thisVal, const Value* args, size_t count) -> Value {
          if (count < 1 || !args[0].isString()) {
            return String::createFromUtf8(rt, R"({"success":false,"message":"Invalid arguments"})");
          }
          std::string request = args[0].asString(rt).utf8(rt);
          const char* result = mtseax_compute(request.c_str());
          std::string resultStr(result ? result : "{}");
          // Free the returned string from Rust
          mtseax_free_string(const_cast<char*>(result));
          return String::createFromUtf8(rt, resultStr);
        }
      );
    }
    
    if (propName == "getInfo") {
      return Function::createFromHostFunction(
        rt,
        PropNameID::forAscii(rt, "getInfo"),
        0,
        [](Runtime& rt, const Value& thisVal, const Value* args, size_t count) -> Value {
          const char* result = mtseax_get_info();
          std::string resultStr(result ? result : "{}");
          mtseax_free_string(const_cast<char*>(result));
          return String::createFromUtf8(rt, resultStr);
        }
      );
    }
    
    if (propName == "shutdown") {
      return Function::createFromHostFunction(
        rt,
        PropNameID::forAscii(rt, "shutdown"),
        0,
        [](Runtime& rt, const Value& thisVal, const Value* args, size_t count) -> Value {
          bool result = mtseax_shutdown();
          return Value(result);
        }
      );
    }
    
    return Value::undefined();
  }

  std::vector<PropNameID> getPropertyNames(Runtime& rt) override {
    return {
      PropNameID::forAscii(rt, "initialize"),
      PropNameID::forAscii(rt, "compute"),
      PropNameID::forAscii(rt, "getInfo"),
      PropNameID::forAscii(rt, "shutdown"),
    };
  }
};

void install(Runtime& rt) {
  auto engine = std::make_shared<MtseaxEngineJSI>();
  rt.global().setProperty(rt, "MtseaxEngine", Object::createFromHostObject(rt, engine));
}

} // namespace mtseax
