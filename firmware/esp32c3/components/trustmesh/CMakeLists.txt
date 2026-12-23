idf_component_register(SRCS "tm_cbor.c" "tm_dice.c" "tm_evidence.c"
                       INCLUDE_DIRS "include"
                       REQUIRES mbedtls)
target_compile_options(${COMPONENT_LIB} PRIVATE -Wall -Wextra -Werror)
