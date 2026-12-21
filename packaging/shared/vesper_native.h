#ifndef VESPER_NATIVE_H
#define VESPER_NATIVE_H

#include <stdint.h>

int32_t vesper_setup_local(const char *data_dir,
                           const char *mailbox_name,
                           const char *password);

void *vesper_service_start(const char *data_dir);
void vesper_service_stop(void *handle);

#endif
