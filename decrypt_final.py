"""
腾讯文档(QQ文档)解密工具 - 最终版
==================================

数据加密链：
原始数据 -> Protocol Buffers序列化 -> zlib压缩 -> Base64编码

解密步骤：
1. Base64解码
2. zlib解压
3. Protobuf解析
4. 提取单元格数据

作者: Claude
日期: 2026-04-28
"""

import base64
import zlib
import json
import re
from typing import Any, Dict, List, Optional
from pathlib import Path


class QQDocsDecryptor:
    """腾讯文档解密器"""

    def __init__(self):
        self.decoded_cells: List[str] = []
        self.metadata: Dict = {}

    def decode_base64_zlib(self, encoded: str) -> bytes:
        """Base64解码 + zlib解压"""
        # 标准化Base64 (URL-safe -> standard)
        b64_std = encoded.replace('-', '+').replace('_', '/')
        # 补齐padding
        padding = 4 - len(b64_std) % 4
        if padding != 4:
            b64_std += '=' * padding

        compressed = base64.b64decode(b64_std)
        return zlib.decompress(compressed)

    def extract_strings_from_protobuf(self, data: bytes) -> List[str]:
        """从Protobuf数据中提取字符串"""
        strings = []

        def parse_protobuf(data, depth=0):
            if depth > 10 or len(data) < 2:
                return

            pos = 0
            while pos < len(data):
                # 读取tag (varint)
                tag = 0
                shift = 0
                while pos < len(data):
                    b = data[pos]
                    pos += 1
                    tag |= (b & 0x7f) << shift
                    if not (b & 0x80):
                        break
                    shift += 7
                    if shift > 31:
                        return

                field_num = tag >> 3
                wire_type = tag & 0x07

                if wire_type == 0:  # Varint
                    while pos < len(data) and (data[pos] & 0x80):
                        pos += 1
                    pos += 1
                elif wire_type == 1:  # 64-bit
                    pos += 8
                elif wire_type == 2:  # Length-delimited
                    # 读取长度
                    length = 0
                    shift = 0
                    while pos < len(data):
                        b = data[pos]
                        pos += 1
                        length |= (b & 0x7f) << shift
                        if not (b & 0x80):
                            break
                        shift += 7

                    if pos + length > len(data):
                        break

                    content = data[pos:pos + length]
                    pos += length

                    # 尝试解码为UTF-8字符串
                    try:
                        text = content.decode('utf-8')
                        # 筛选有意义的文本
                        if len(text) >= 2:
                            # 检查是否包含中文
                            has_chinese = any('\u4e00' <= c <= '\u9fff' for c in text)
                            # 检查是否是内部格式字符串
                            is_internal = text.startswith('\n') and (
                                len(text) < 5 or
                                text[1:2].isdigit() or
                                text[1:2] in ' \t'
                            )

                            if has_chinese and not is_internal:
                                # 清理控制字符
                                clean = re.sub(r'[\x00-\x1f\x7f-\x9f]', '', text).strip()
                                if clean and clean not in strings:
                                    strings.append(clean)
                    except:
                        pass

                    # 递归解析嵌套消息
                    parse_protobuf(content, depth + 1)

                elif wire_type == 5:  # 32-bit
                    pos += 4
                else:
                    break

        parse_protobuf(data)
        return strings

    def parse_har_file(self, har_path: str) -> Dict:
        """解析HAR文件"""
        with open(har_path, 'r', encoding='utf-8') as f:
            har = json.load(f)

        result = {
            'metadata': {},
            'encrypted_fields': [],
            'cell_values': []
        }

        for entry in har['log']['entries']:
            url = entry['request']['url']

            # 查找opendoc API
            if 'opendoc' in url and 'dop-api' in url:
                response = entry['response']
                text = response.get('content', {}).get('text', '')

                if text and text.startswith('clientVarsCallback('):
                    json_str = text[len('clientVarsCallback('):-1]
                    data = json.loads(json_str)

                    # 提取元数据
                    body_data = data.get('bodyData', {})
                    client_vars = data.get('clientVars', {})

                    result['metadata'] = {
                        'title': body_data.get('initialTitle') or client_vars.get('title', ''),
                        'doc_id': url.split('id=')[-1].split('&')[0] if 'id=' in url else '',
                        'local_pad_id': body_data.get('localPadId', ''),
                        'pad_type': body_data.get('padType', ''),
                    }

                    # 提取加密数据
                    collab = client_vars.get('collab_client_vars', {})
                    initial_text = collab.get('initialAttributedText', {})
                    text_data = initial_text.get('text')

                    # 处理text (可能是list或dict)
                    text_items = []
                    if isinstance(text_data, dict):
                        text_items = [text_data]
                    elif isinstance(text_data, list):
                        text_items = text_data

                    for item in text_items:
                        if not isinstance(item, dict):
                            continue

                        # 提取workbook
                        workbook = item.get('workbook')
                        if workbook:
                            result['encrypted_fields'].append({
                                'name': 'workbook',
                                'data': workbook
                            })

                        # 提取block_datas
                        for block in item.get('block_datas', []):
                            related_sheet = block.get('related_sheet')
                            if related_sheet:
                                result['encrypted_fields'].append({
                                    'name': 'block_data',
                                    'data': related_sheet
                                })

        return result

    def decrypt_har(self, har_path: str) -> Dict:
        """解密HAR文件中的文档内容"""
        print(f"Parsing HAR file: {har_path}")
        har_data = self.parse_har_file(har_path)

        self.metadata = har_data['metadata']
        all_cells = []

        print(f"Found {len(har_data['encrypted_fields'])} encrypted fields")

        for i, field in enumerate(har_data['encrypted_fields']):
            print(f"  Decrypting {field['name']} ({i+1}/{len(har_data['encrypted_fields'])})...")
            try:
                raw = self.decode_base64_zlib(field['data'])
                cells = self.extract_strings_from_protobuf(raw)
                all_cells.extend(cells)
                print(f"    Found {len(cells)} cell values")
            except Exception as e:
                print(f"    Error: {e}")

        # 去重并排序
        self.decoded_cells = list(dict.fromkeys(all_cells))

        return {
            'metadata': self.metadata,
            'cell_values': self.decoded_cells
        }

    def export_results(self, output_path: str = None):
        """导出结果"""
        if output_path is None:
            output_path = "decrypted_result.json"

        result = {
            'metadata': self.metadata,
            'cell_values': self.decoded_cells
        }

        with open(output_path, 'w', encoding='utf-8') as f:
            json.dump(result, f, ensure_ascii=False, indent=2)

        print(f"Results exported to: {output_path}")


def main():
    import sys

    print("=" * 60)
    print("Tencent Docs (QQ Docs) Decryptor")
    print("=" * 60)
    print()

    # 获取HAR文件路径
    har_path = sys.argv[1] if len(sys.argv) > 1 else "docs.qq.com.har"

    if not Path(har_path).exists():
        print(f"Error: File not found: {har_path}")
        print("\nUsage: python decrypt_final.py [har_file_path]")
        return

    # 解密
    decryptor = QQDocsDecryptor()
    result = decryptor.decrypt_har(har_path)

    # 显示结果
    print()
    print("=" * 60)
    print("DECRYPTION RESULTS")
    print("=" * 60)

    if result['metadata']:
        print("\nDocument Info:")
        for k, v in result['metadata'].items():
            if v:
                print(f"  {k}: {v}")

    print(f"\nTotal cell values extracted: {len(result['cell_values'])}")

    if result['cell_values']:
        print("\nCell values found:")
        for i, val in enumerate(result['cell_values'], 1):
            # 过滤不可打印字符
            safe_val = ''.join(c if c.isprintable() or c in ' \t\n' else '?' for c in val)
            try:
                print(f"  {i}. {safe_val}")
            except:
                print(f"  {i}. [contains special chars]")

    # 导出
    output_path = Path(har_path).stem + "_result.json"
    decryptor.export_results(output_path)

    print()
    print("=" * 60)
    print("Decryption Summary:")
    print("  1. Base64 decode (URL-safe)")
    print("  2. zlib decompress")
    print("  3. Protobuf parse")
    print("  4. Extract UTF-8 strings")
    print("=" * 60)


if __name__ == '__main__':
    main()
