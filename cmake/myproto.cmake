add_subdirectory(3rdparty/simple-protobuf)

# spb-protoc runs on the build host to generate C++ protobuf sources.
if(APPLE AND TARGET spb-protoc)
    set_target_properties(spb-protoc PROPERTIES OSX_ARCHITECTURES "${CMAKE_HOST_SYSTEM_PROCESSOR}")
endif()

spb_protobuf_generate_cpp(PROTO_SRCS PROTO_HDRS core/gen/libcore.proto)

add_library(myproto STATIC ${PROTO_SRCS} ${PROTO_HDRS})
target_link_libraries(myproto
        PUBLIC
        spb-proto
        )
