cmake_minimum_required(VERSION 3.10)
project(DSSE_Hierarchical_Auth)

set(CMAKE_CXX_STANDARD 17)

# 核心优化：
# -O3: 最高级优化
# -march=native: 使用当前 CPU 的所有指令集 (AVX2/AVX-512/AES-NI)
# -pthread: Linux 多线程支持
set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} -O3 -march=native -pthread -Wall")

# 查找 OpenMP (用于 Server 并行检索或 OpenSSL 内部优化)
find_package(OpenMP REQUIRED)
if(OpenMP_CXX_FOUND)
    set(CMAKE_CXX_FLAGS "${CMAKE_CXX_FLAGS} ${OpenMP_CXX_FLAGS}")
    set(CMAKE_EXE_LINKER_FLAGS "${CMAKE_EXE_LINKER_FLAGS} ${OpenMP_CXX_FLAGS}")
endif()

# 查找 OpenSSL (用于 AES/HMAC/EC)
find_package(OpenSSL REQUIRED)

# 包含头文件目录
include_directories(src)
include_directories(${OPENSSL_INCLUDE_DIR})

# 源文件列表 
# 假设你的所有实现都在 src/main.cpp 中（或者你将实现分拆到了对应的 .cpp 文件）
# 如果你拆分了文件，请在这里添加，例如: src/DataOwner.cpp src/DataUser.cpp ...
set(SOURCES
    src/main.cpp
)

add_executable(dsseha_benchmark ${SOURCES})

# 链接库：OpenSSL, OpenMP, pthread, dl
target_link_libraries(dsseha_benchmark OpenSSL::SSL OpenSSL::Crypto OpenMP::OpenMP_CXX pthread dl)