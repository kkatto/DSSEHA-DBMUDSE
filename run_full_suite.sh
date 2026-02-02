#!/bin/bash

# 遇到错误立即停止
set -e

echo "=================================================="
echo "   DSSE Hierarchical Auth - Benchmark Suite      "
echo "=================================================="

# =========================================================
# 性能优化配置 (Performance Tuning - 针对 4 核 CPU)
# =========================================================

# 1. 指定核心数 (根据你的虚拟机或物理机配置修改)
CORE_COUNT=4

# 2. 环境变量配置
export OMP_NUM_THREADS=$CORE_COUNT  # 限制线程数等于核心数
export OMP_PROC_BIND=true           # 防止线程在核心间漂移
export OMP_PLACES=cores             # 绑定到物理核
export OMP_WAIT_POLICY=active       # 短任务忙等待，减少调度开销

echo ">>> [System Config] Cores: $CORE_COUNT | OMP Threads: $OMP_NUM_THREADS"

# =========================================================
# 构建与清理
# =========================================================

echo "[*] Cleaning previous build artifacts..."
rm -rf build 
mkdir -p build

# 1. 构建项目
echo "[*] Building Project..."
cd build

# 开启 Release 模式以启用 -O3 优化
cmake -DCMAKE_BUILD_TYPE=Release .. 
make -j${CORE_COUNT}
cd ..

EXECUTABLE="./build/dsseha_benchmark"
if [ ! -f "$EXECUTABLE" ]; then
    echo "Error: Executable not found at $EXECUTABLE"
    exit 1
fi

echo "[*] Build Success!"
echo "========================================"

# =========================================================
# 运行实验
# =========================================================

# 绑定 CPU 0-3 (如果是4核机器)
RUN_CMD="taskset -c 0-3 $EXECUTABLE"

echo ">>> Starting Benchmarks using: $RUN_CMD"

# 定义结果输出目录
OUTPUT_DIR="results_dsse"
mkdir -p $OUTPUT_DIR

# # Exp: 搜索性能 vs 数据规模
# echo "[1/1] Running Search Scalability Test..."
# $RUN_CMD search_time > "${OUTPUT_DIR}/search_time.csv"
# echo "      -> Saved to ${OUTPUT_DIR}/search_time.csv"

# Exp: 搜索性能 vs 数据规模
echo "[2/2] Running update_time Test..."
$RUN_CMD update_time > "${OUTPUT_DIR}/update_time.csv"
echo "      -> Saved to ${OUTPUT_DIR}/update_time.csv"

echo "========================================"
echo "   Benchmark Completed Successfully!    "
echo "   Results are in '${OUTPUT_DIR}/'      "
echo "========================================"