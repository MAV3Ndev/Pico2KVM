if(NOT DEFINED OUTPUT)
  message(FATAL_ERROR "OUTPUT must point to generated/build_epoch.h")
endif()

string(TIMESTAMP BUILD_EPOCH "%s" UTC)
file(WRITE "${OUTPUT}"
     "#pragma once\n#define PICO2KVM_BUILD_EPOCH ${BUILD_EPOCH}\n")
