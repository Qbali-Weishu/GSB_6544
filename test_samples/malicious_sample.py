#!/usr/bin/env python3
# 这是一个测试样本文件
# 包含YARA规则匹配的特定字符串

import sys

def main():
    print("Test sample file")
    # 下面是恶意软件特征标记 - 用于测试YARA规则
    test_signature = "MALWARE_TEST_SIGNATURE_2026"
    print(f"Signature: {test_signature}")
    return 0

if __name__ == "__main__":
    sys.exit(main())