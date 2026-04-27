#!/usr/bin/env python3
import argparse
import hashlib
import json
import os
import sys

try:
    import yara
except ImportError:
    print("错误: 请先安装yara库: pip install yara-python")
    sys.exit(1)


def load_config(config_path):
    try:
        with open(config_path, 'r', encoding='utf-8') as f:
            config = json.load(f)
        if not isinstance(config, list):
            print(f"错误: 配置文件格式错误，应为数组格式")
            sys.exit(1)
        return config
    except FileNotFoundError:
        print(f"错误: 配置文件不存在: {config_path}")
        print("提示: 确保 mal-config.json 文件存在于程序同目录下")
        sys.exit(1)
    except json.JSONDecodeError as e:
        print(f"错误: 配置文件JSON格式错误: {e}")
        print("提示: 检查 mal-config.json 的语法是否正确")
        sys.exit(1)
    except Exception as e:
        print(f"错误: 加载配置文件失败: {e}")
        sys.exit(1)


def get_argument_parser(config):
    parser = argparse.ArgumentParser(
        description="恶意文件检测工具 - 支持SHA256哈希比对和YARA规则扫描"
    )
    
    for arg in config:
        keyword = arg['keyword'].lstrip('-')
        default = arg['default'] if arg['default'] != "" else None
        help_text = arg['desc']
        
        if default == "false":
            parser.add_argument(
                arg['keyword'],
                action='store_true',
                help=help_text
            )
        else:
            parser.add_argument(
                arg['keyword'],
                default=default,
                help=help_text
            )
    
    return parser


def calculate_sha256(file_path):
    sha256_hash = hashlib.sha256()
    with open(file_path, "rb") as f:
        for byte_block in iter(lambda: f.read(4096), b""):
            sha256_hash.update(byte_block)
    return sha256_hash.hexdigest()


def load_hash_blacklist(hashlist_path):
    blacklist = set()
    if not hashlist_path:
        return blacklist
    
    if not os.path.exists(hashlist_path):
        print(f"警告: 哈希黑名单文件不存在: {hashlist_path}")
        return blacklist
    
    with open(hashlist_path, 'r', encoding='utf-8') as f:
        for line in f:
            line = line.strip().lower()
            if line and not line.startswith('#'):
                blacklist.add(line)
    
    return blacklist


def load_yara_rules(rules_dir):
    compiled_rules_list = []
    total_rule_files = 0
    failed_rule_files = 0
    yara_requested = False
    
    if not rules_dir:
        return None, total_rule_files, failed_rule_files, yara_requested
    
    yara_requested = True
    
    if not os.path.exists(rules_dir):
        print(f"\n[!] 错误: YARA规则目录不存在: {rules_dir}")
        return None, total_rule_files, failed_rule_files, yara_requested
    
    rule_files = []
    for root, dirs, files in os.walk(rules_dir):
        for file in files:
            if file.endswith('.yar') or file.endswith('.yara'):
                rule_files.append(os.path.join(root, file))
    
    total_rule_files = len(rule_files)
    
    if not rule_files:
        print(f"\n[!] 警告: 未找到任何YARA规则文件在目录: {rules_dir}")
        return None, total_rule_files, failed_rule_files, yara_requested
    
    for rule_file in rule_files:
        try:
            namespace = os.path.splitext(os.path.basename(rule_file))[0]
            compiled = yara.compile(filepath=rule_file)
            compiled_rules_list.append({
                'namespace': namespace,
                'rules': compiled,
                'file': rule_file
            })
            print(f"  [OK] 加载规则: {rule_file}")
        except Exception as e:
            failed_rule_files += 1
            print(f"  [跳过] 规则文件语法错误: {rule_file}")
            print(f"         错误: {e}")
    
    success_count = total_rule_files - failed_rule_files
    
    if success_count == 0:
        print(f"\n[!] 警告: 所有 {total_rule_files} 个YARA规则文件都加载失败")
        return None, total_rule_files, failed_rule_files, yara_requested
    elif failed_rule_files > 0:
        print(f"\n[!] 注意: 成功加载 {success_count}/{total_rule_files} 个规则文件, 跳过 {failed_rule_files} 个有问题的文件")
    else:
        print(f"\nYARA规则加载成功: {success_count} 个规则文件")
    
    return compiled_rules_list, total_rule_files, failed_rule_files, yara_requested


def scan_with_yara(rules_list, file_path):
    matches = []
    scan_errors = 0
    
    for rule_item in rules_list:
        try:
            rules = rule_item['rules']
            namespace = rule_item['namespace']
            results = rules.match(file_path)
            for match in results:
                rule_name = match.rule
                for string_match in match.strings:
                    string_id = string_match.identifier
                    for instance in string_match.instances:
                        matches.append({
                            'rule': rule_name,
                            'namespace': namespace,
                            'offset': instance.offset,
                            'string_id': string_id,
                            'content': instance.matched_data
                        })
        except Exception as e:
            scan_errors += 1
            print(f"警告: YARA扫描失败 {file_path}: {e}")
    
    return matches, scan_errors


def get_target_files(targets, recursive):
    target_files = []
    
    if os.path.isfile(targets):
        target_files.append(targets)
    elif os.path.isdir(targets):
        if recursive:
            for root, dirs, files in os.walk(targets):
                for file in files:
                    target_files.append(os.path.join(root, file))
        else:
            for file in os.listdir(targets):
                full_path = os.path.join(targets, file)
                if os.path.isfile(full_path):
                    target_files.append(full_path)
    else:
        print(f"错误: 目标路径不存在: {targets}")
        sys.exit(1)
    
    return target_files


def main():
    script_dir = os.path.dirname(os.path.abspath(__file__))
    config_path = os.path.join(script_dir, 'mal-config.json')
    
    config = load_config(config_path)
    parser = get_argument_parser(config)
    
    args = parser.parse_args()
    
    targets = args.targets
    hashlist_path = args.hashlist
    yara_rules_dir = args.yara_rules
    recursive = args.recursive
    
    if not targets:
        print("错误: 必须指定目标文件或目录 (--targets)")
        parser.print_help()
        sys.exit(1)
    
    print("=" * 60)
    print("恶意文件检测工具")
    print("=" * 60)
    print(f"目标: {targets}")
    print(f"哈希黑名单: {hashlist_path or '未指定'}")
    print(f"YARA规则目录: {yara_rules_dir or '未指定'}")
    print(f"递归扫描: {'是' if recursive else '否'}")
    print("=" * 60)
    
    hash_blacklist = load_hash_blacklist(hashlist_path)
    yara_rules_list, total_rule_files, failed_rule_files, yara_requested = load_yara_rules(yara_rules_dir)
    
    target_files = get_target_files(targets, recursive)
    
    if not target_files:
        print("错误: 未找到任何目标文件")
        sys.exit(1)
    
    print(f"\n开始扫描 {len(target_files)} 个文件...\n")
    
    threatened_files = set()
    unreadable_files = 0
    yara_scan_error_count = 0
    
    for file_path in target_files:
        file_findings = []
        
        try:
            file_hash = calculate_sha256(file_path)
        except Exception as e:
            unreadable_files += 1
            print(f"警告: 无法读取文件 {file_path}: {e}")
            continue
        
        if hash_blacklist and file_hash in hash_blacklist:
            finding = {
                'file': file_path,
                'hash': file_hash,
                'type': 'hash_blacklist',
                'message': '文件哈希在黑名单中'
            }
            file_findings.append(finding)
        
        if yara_rules_list:
            yara_matches, scan_errors = scan_with_yara(yara_rules_list, file_path)
            yara_scan_error_count += scan_errors
            for match in yara_matches:
                finding = {
                    'file': file_path,
                    'hash': file_hash,
                    'type': 'yara_match',
                    'rule': match['rule'],
                    'namespace': match.get('namespace', ''),
                    'offset': match['offset'],
                    'string_id': match['string_id'],
                    'message': f"YARA规则命中: {match['rule']} (偏移: {hex(match['offset'])})"
                }
                file_findings.append(finding)
        
        if file_findings:
            threatened_files.add(file_path)
            print(f"\n[!] 发现威胁: {file_path}")
            print(f"    SHA256: {file_hash}")
            for finding in file_findings:
                if finding['type'] == 'hash_blacklist':
                    print(f"    [哈希黑名单] {finding['message']}")
                elif finding['type'] == 'yara_match':
                    print(f"    [YARA规则] 规则: {finding['rule']}, 偏移: {hex(finding['offset'])}")
    
    print("\n" + "=" * 60)
    print(f"扫描完成. 共扫描 {len(target_files)} 个文件, 发现 {len(threatened_files)} 个威胁文件.")
    
    status_messages = []
    if unreadable_files > 0:
        status_messages.append(f"{unreadable_files} 个文件无法读取")
    if yara_scan_error_count > 0:
        status_messages.append(f"{yara_scan_error_count} 次YARA扫描失败")
    
    if yara_requested:
        if yara_rules_list:
            success_count = total_rule_files - failed_rule_files
            if failed_rule_files > 0:
                status_messages.append(f"YARA规则: {success_count}/{total_rule_files} 个加载成功, {failed_rule_files} 个跳过")
            else:
                status_messages.append(f"YARA规则: {success_count} 个加载成功")
        else:
            status_messages.append("警告: YARA规则扫描未启用（规则加载失败或无有效规则）")
    
    if status_messages:
        print("状态: " + ", ".join(status_messages))
    
    print("=" * 60)


if __name__ == "__main__":
    main()