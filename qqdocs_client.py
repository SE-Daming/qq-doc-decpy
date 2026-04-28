"""
腾讯文档(QQ文档)完整解析客户端
================================
功能：
1. 解析HAR文件，提取所有API请求和响应
2. 解密加密的文档内容
3. 导出为可读格式（JSON/Excel/CSV）

数据格式：
- 加密链：原始数据 -> protobuf序列化 -> zlib压缩 -> Base64编码
- 主要字段：workbook, related_sheet, block_datas
"""

import base64
import zlib
import json
import re
import struct
from typing import Any, Dict, List, Tuple, Optional
from dataclasses import dataclass
from pathlib import Path


@dataclass
class Cell:
    """单元格数据"""
    row: int
    col: int
    value: Any
    cell_type: str = "string"  # string, number, formula, etc.


@dataclass
class Sheet:
    """工作表数据"""
    sheet_id: str
    name: str
    cells: List[Cell]
    max_row: int = 0
    max_col: int = 0


# ============================================
# Protocol Buffers 解析器
# ============================================

class ProtobufDecoder:
    """Protobuf解码器"""

    WIRE_VARINT = 0
    WIRE_64BIT = 1
    WIRE_LENGTH_DELIMITED = 2
    WIRE_START_GROUP = 3
    WIRE_END_GROUP = 4
    WIRE_32BIT = 5

    def __init__(self, data: bytes):
        self.data = data
        self.pos = 0
        self.end = len(data)

    def remaining(self) -> int:
        return self.end - self.pos

    def read_byte(self) -> int:
        if self.pos >= self.end:
            raise EOFError("No more data to read")
        b = self.data[self.pos]
        self.pos += 1
        return b

    def read_bytes(self, n: int) -> bytes:
        if self.pos + n > self.end:
            raise EOFError(f"Not enough data: need {n}, have {self.remaining()}")
        result = self.data[self.pos:self.pos + n]
        self.pos += n
        return result

    def read_varint(self) -> int:
        """读取变长整数"""
        result = 0
        shift = 0
        while True:
            b = self.read_byte()
            result |= (b & 0x7f) << shift
            if not (b & 0x80):
                break
            shift += 7
            if shift > 63:
                raise ValueError("Varint too long")
        return result

    def read_signed_varint(self) -> int:
        """读取有符号变长整数（ZigZag编码）"""
        n = self.read_varint()
        return (n >> 1) ^ -(n & 1)

    def read_fixed32(self) -> int:
        """读取32位固定长度整数"""
        return struct.unpack('<I', self.read_bytes(4))[0]

    def read_fixed64(self) -> int:
        """读取64位固定长度整数"""
        return struct.unpack('<Q', self.read_bytes(8))[0]

    def read_float(self) -> float:
        """读取32位浮点数"""
        return struct.unpack('<f', self.read_bytes(4))[0]

    def read_double(self) -> float:
        """读取64位浮点数"""
        return struct.unpack('<d', self.read_bytes(8))[0]

    def read_string(self, length: int) -> str:
        """读取UTF-8字符串"""
        data = self.read_bytes(length)
        return data.decode('utf-8', errors='replace')

    def skip_field(self, wire_type: int):
        """跳过字段"""
        if wire_type == self.WIRE_VARINT:
            self.read_varint()
        elif wire_type == self.WIRE_64BIT:
            self.read_bytes(8)
        elif wire_type == self.WIRE_LENGTH_DELIMITED:
            length = self.read_varint()
            self.read_bytes(length)
        elif wire_type == self.WIRE_32BIT:
            self.read_bytes(4)
        else:
            raise ValueError(f"Unknown wire type: {wire_type}")

    def decode_message(self) -> Dict[int, Any]:
        """解码整个消息"""
        result = {}

        while self.pos < self.end:
            # 读取tag
            tag = self.read_varint()
            field_number = tag >> 3
            wire_type = tag & 0x07

            # 读取值
            if wire_type == self.WIRE_VARINT:
                value = self.read_varint()
            elif wire_type == self.WIRE_64BIT:
                value = self.read_bytes(8)
            elif wire_type == self.WIRE_LENGTH_DELIMITED:
                length = self.read_varint()
                raw_bytes = self.read_bytes(length)
                # 尝试解析为字符串或嵌套消息
                value = self._decode_length_delimited(raw_bytes)
            elif wire_type == self.WIRE_32BIT:
                value = self.read_bytes(4)
            else:
                self.skip_field(wire_type)
                continue

            # 处理重复字段
            if field_number in result:
                if not isinstance(result[field_number], list):
                    result[field_number] = [result[field_number]]
                result[field_number].append(value)
            else:
                result[field_number] = value

        return result

    def _decode_length_delimited(self, data: bytes) -> Any:
        """解码length-delimited字段"""
        # 尝试解析为UTF-8字符串
        try:
            text = data.decode('utf-8')
            # 检查是否主要是可打印字符
            printable_ratio = sum(1 for c in text if c.isprintable() or c in '\n\r\t') / len(text)
            if printable_ratio > 0.8:
                return {'type': 'string', 'value': text}
        except:
            pass

        # 尝试解析为嵌套消息
        try:
            decoder = ProtobufDecoder(data)
            nested = decoder.decode_message()
            if nested:
                return {'type': 'message', 'value': nested}
        except:
            pass

        # 返回原始字节
        return {'type': 'bytes', 'value': data.hex()}


# ============================================
# 腾讯文档专用解析器
# ============================================

class QQDocsParser:
    """腾讯文档解析器"""

    def __init__(self):
        self.sheets: List[Sheet] = []
        self.raw_data: Dict = {}

    def decode_base64_zlib(self, encoded: str) -> bytes:
        """解码Base64+zlib数据"""
        # 标准化Base64
        b64_std = encoded.replace('-', '+').replace('_', '/')
        padding = 4 - len(b64_std) % 4
        if padding != 4:
            b64_std += '=' * padding

        # Base64解码
        compressed = base64.b64decode(b64_std)

        # zlib解压
        return zlib.decompress(compressed)

    def parse_workbook(self, encoded: str) -> Dict:
        """解析workbook数据"""
        raw = self.decode_base64_zlib(encoded)
        decoder = ProtobufDecoder(raw)
        return decoder.decode_message()

    def extract_cell_values(self, data: Dict, path: str = "") -> List[Tuple[str, str]]:
        """递归提取所有单元格值"""
        results = []

        if isinstance(data, dict):
            if data.get('type') == 'string':
                value = data['value']
                if value and value.strip():
                    results.append((path, value))
            elif data.get('type') == 'message':
                results.extend(self.extract_cell_values(data['value'], path))
            else:
                for k, v in data.items():
                    if k not in ('type', 'value'):
                        results.extend(self.extract_cell_values(v, f"{path}.{k}"))
        elif isinstance(data, list):
            for i, item in enumerate(data):
                results.extend(self.extract_cell_values(item, f"{path}[{i}]"))

        return results

    def find_cell_data_in_protobuf(self, raw_data: bytes) -> List[Dict]:
        """
        在原始protobuf数据中查找单元格数据
        通过递归解析protobuf结构找到单元格内容
        """
        cells = []

        def parse_and_extract(data, depth=0):
            """递归解析protobuf并提取字符串"""
            pos = 0
            while pos < len(data):
                if pos >= len(data):
                    break

                # 读取tag (varint)
                tag_start = pos
                tag = 0
                shift = 0
                while pos < len(data):
                    b = data[pos]
                    pos += 1
                    tag |= (b & 0x7f) << shift
                    if not (b & 0x80):
                        break
                    shift += 7

                field_num = tag >> 3
                wire_type = tag & 0x07

                if wire_type == 0:  # Varint
                    # 跳过varint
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

                    content = data[pos:pos+length]
                    pos += length

                    # 尝试解码为UTF-8字符串
                    try:
                        text = content.decode('utf-8')
                        # 检查是否包含有意义的内容
                        # 过滤掉内部格式字符串（以\n开头包含数字或特殊字符的）
                        if len(text) >= 2:
                            # 检查是否有中文或实际内容
                            has_chinese = any('\u4e00' <= c <= '\u9fff' for c in text)
                            has_alpha = any(c.isalpha() and ord(c) > 127 for c in text)
                            is_internal = text.startswith('\n') and (len(text) < 10 or text[1:2].isdigit())

                            if (has_chinese or has_alpha) and not is_internal:
                                # 清理前导的控制字符
                                clean_text = text.lstrip('\n\x00')
                                if clean_text:
                                    cells.append({
                                        'offset': pos - length,
                                        'length': length,
                                        'text': clean_text,
                                        'field': field_num
                                    })
                            elif not text.startswith('\n') and text.replace('\n', '').replace('\t', '').strip():
                                # 其他可读文本
                                cells.append({
                                    'offset': pos - length,
                                    'length': length,
                                    'text': text,
                                    'field': field_num
                                })
                    except:
                        pass

                    # 递归解析嵌套消息
                    if depth < 5 and length > 2:
                        try:
                            parse_and_extract(content, depth + 1)
                        except:
                            pass
                elif wire_type == 5:  # 32-bit
                    pos += 4
                else:
                    break

        parse_and_extract(raw_data)
        return cells


# ============================================
# HAR文件解析器
# ============================================

class HARParser:
    """HAR文件解析器"""

    def __init__(self, har_path: str):
        self.har_path = har_path
        self.entries: List[Dict] = []
        self.doc_data: Dict = {}

    def parse(self) -> Dict:
        """解析HAR文件"""
        with open(self.har_path, 'r', encoding='utf-8') as f:
            har_data = json.load(f)

        self.entries = har_data.get('log', {}).get('entries', [])
        return self.extract_doc_data()

    def extract_doc_data(self) -> Dict:
        """提取文档数据"""
        result = {
            'opendoc': None,
            'workbook': None,
            'related_sheet': None,
            'block_datas': [],
            'cells': []
        }

        for entry in self.entries:
            url = entry.get('request', {}).get('url', '')

            # 查找opendoc API
            if 'opendoc' in url:
                response = entry.get('response', {})
                content = response.get('content', {})
                text = content.get('text', '')

                if text:
                    # 解析JSONP响应
                    if text.startswith('clientVarsCallback('):
                        json_str = text[len('clientVarsCallback('):-1]
                        try:
                            data = json.loads(json_str)
                            result['opendoc'] = data

                            # 提取workbook数据
                            client_vars = data.get('clientVars', {})
                            collab_vars = client_vars.get('collab_client_vars', {})
                            initial_text = collab_vars.get('initialAttributedText', {})
                            text_data = initial_text.get('text')

                            # text可能是列表或字典
                            if isinstance(text_data, dict):
                                workbook = text_data.get('workbook')
                                if workbook:
                                    result['workbook'] = workbook

                                # 提取block_datas
                                block_datas = text_data.get('block_datas', [])
                                for block in block_datas:
                                    related_sheet = block.get('related_sheet')
                                    if related_sheet:
                                        result['block_datas'].append({
                                            'related_sheet': related_sheet,
                                            'end_row_index': block.get('end_row_index'),
                                            'end_col_index': block.get('end_col_index')
                                        })
                                        if not result['related_sheet']:
                                            result['related_sheet'] = related_sheet

                            elif isinstance(text_data, list):
                                # text是列表格式
                                for item in text_data:
                                    if isinstance(item, dict):
                                        workbook = item.get('workbook')
                                        if workbook:
                                            result['workbook'] = workbook

                                        block_datas = item.get('block_datas', [])
                                        for block in block_datas:
                                            related_sheet = block.get('related_sheet')
                                            if related_sheet:
                                                result['block_datas'].append({
                                                    'related_sheet': related_sheet,
                                                    'end_row_index': block.get('end_row_index'),
                                                    'end_col_index': block.get('end_col_index')
                                                })
                                                if not result['related_sheet']:
                                                    result['related_sheet'] = related_sheet

                        except json.JSONDecodeError as e:
                            print(f"JSON parse error: {e}")

            # 查找其他可能有用的API
            if 'sheet' in url and 'get' in url.lower():
                pass  # 可以扩展

        return result


# ============================================
# 完整的解密客户端
# ============================================

class QQDocsClient:
    """腾讯文档解密客户端"""

    def __init__(self):
        self.parser = QQDocsParser()

    def decrypt_from_har(self, har_path: str) -> Dict:
        """从HAR文件解密文档内容"""
        print(f"[1] Parsing HAR file: {har_path}")
        har_parser = HARParser(har_path)
        doc_data = har_parser.parse()

        result = {
            'metadata': {},
            'sheets': [],
            'raw_values': []
        }

        # 提取元数据
        if doc_data.get('opendoc'):
            opendoc = doc_data['opendoc']
            body_data = opendoc.get('bodyData', {})
            client_vars = opendoc.get('clientVars', {})

            # 安全获取嵌套属性
            collab_vars = client_vars.get('collab_client_vars', {})
            initial_text = collab_vars.get('initialAttributedText', {})
            text_data = initial_text.get('text', {})
            if isinstance(text_data, dict):
                max_row = text_data.get('max_row')
                max_col = text_data.get('max_col')
            else:
                max_row = None
                max_col = None

            result['metadata'] = {
                'title': body_data.get('initialTitle') or client_vars.get('title'),
                'description': body_data.get('description'),
                'doc_id': body_data.get('cont', '').split('/')[-1] if body_data.get('cont') else None,
                'local_pad_id': body_data.get('localPadId'),
                'pad_type': body_data.get('padType'),
                'owner_id': client_vars.get('ownerId'),
                'last_modify_user': client_vars.get('lastModifyUser'),
                'max_row': max_row,
                'max_col': max_col,
            }

        # 解密workbook数据
        if doc_data.get('workbook'):
            print("[2] Decrypting workbook data...")
            try:
                workbook_raw = self.parser.decode_base64_zlib(doc_data['workbook'])
                cells = self.parser.find_cell_data_in_protobuf(workbook_raw)
                result['raw_values'].extend(cells)
                print(f"    Found {len(cells)} cell values in workbook")
            except Exception as e:
                print(f"    Error decrypting workbook: {e}")

        # 解密block_datas
        for i, block in enumerate(doc_data.get('block_datas', [])):
            print(f"[3.{i+1}] Decrypting block_data {i+1}...")
            try:
                block_raw = self.parser.decode_base64_zlib(block['related_sheet'])
                cells = self.parser.find_cell_data_in_protobuf(block_raw)
                for cell in cells:
                    cell['block_index'] = i
                result['raw_values'].extend(cells)
                print(f"    Found {len(cells)} cell values in block {i+1}")
            except Exception as e:
                print(f"    Error decrypting block {i+1}: {e}")

        return result

    def decrypt_single_field(self, encoded: str) -> Dict:
        """解密单个字段"""
        try:
            raw = self.parser.decode_base64_zlib(encoded)

            # 解析protobuf
            decoder = ProtobufDecoder(raw)
            parsed = decoder.decode_message()

            # 提取单元格值
            cells = self.parser.find_cell_data_in_protobuf(raw)

            return {
                'success': True,
                'raw_length': len(raw),
                'parsed': parsed,
                'cells': cells
            }
        except Exception as e:
            return {
                'success': False,
                'error': str(e)
            }

    def export_to_json(self, data: Dict, output_path: str):
        """导出为JSON"""
        with open(output_path, 'w', encoding='utf-8') as f:
            json.dump(data, f, ensure_ascii=False, indent=2)
        print(f"Exported to {output_path}")


# ============================================
# 主函数
# ============================================

def main():
    import sys

    print("=" * 70)
    print("Tencent Docs (QQ Docs) Decryption Client")
    print("=" * 70)

    # 默认HAR文件路径
    har_path = "docs.qq.com.har"

    # 检查命令行参数
    if len(sys.argv) > 1:
        har_path = sys.argv[1]

    # 检查文件是否存在
    if not Path(har_path).exists():
        print(f"Error: HAR file not found: {har_path}")
        print("\nUsage: python qqdocs_client.py [har_file_path]")
        print("\nDecrypting sample data instead...")

        # 使用示例数据
        sample_workbook = 'eAHsVl9oFNcanzO7Ozv58s+siXc93qtDFG/ucCOz2c3uZl4u2SSb3I1RMXsFfTtJJrvHzM7I7Kz3RrhgtS2ipFjUEsSCBYvRQrvUgCGglT5UaymkCq1EWijR1EYffKp9kZQzM4l/KS2U9qUMOeH7zm++73d+329mB8YaRIS5xiAEopuUTYrcLKLQP7AIQiqlJDMtjZxcBXD34rt3Lp26985EREGqT7yGUryIM9x2Tm4SV02j9ZgHrnE1rIQ6qO2jg5ZZNIdtaSfp0ajKh3mZlzn5Zkhs+BB9HsLXQ3A1BBcQ1KhV4QpZBEFRFEVRcI1aFRZkEYR0Op1Op+UqDIyI0tWSjEXUKgws6kqyK+NFrUoikura5UWdncloLLbbi9pb2bXPi9KxjpZY9DDywnhHW3uncnIpTKTbU62t55fCWDyRTManl8K2eFxJdM4iDn9RCY8CUAe1UN1BdDpgUWkzzeVtzAMn88Cpa0AAf2YPMXAd1M5PTc0dmJw7cHHu4MG5Ax+oq0EAfw8xcrgWqu+fffPB2/ulhQun7x8/oYZAAH8PMYpYBOHu+0fuXDqmhkFwcjaugar5t8rfTZbnx9/4/r3jqtOl3SIDuA5qs7SgFaUt2n+l7WaBGO5mjzZgvWwzBAL4s3lCmZZZkjcLRK1juS47T3EQAltGiU5cWEozcgy2w6LGkJfrLu22WK4/b5VsqjawW3vzBQtXQkWfaeop0yKGW7HXGCKsYrZk5Lwm3SWrxFLbCdlL1Xp2cwcxihhA7CrtyWsFSlTJyeY1C6+C+m06MWyS0wzNlljOHNE0dS1D7KSU4noIPWU3KqUItam7n6UD9rP7PbRAdDJK1JXs/myeEFwBwb4dUsrUqXviTm0vYafrI0aO6B5Q00sM2E1KNilQ92xZUtDZQTYTO0/Uv7GC/aPWIF4JdV1F2yJGTtNNqWtIKxa9flutUadfL9Ep08Mh0aePFljtXmLZdIS4cm4mpsnk7DRHOvKksIe4RuinRp4Z4d/FEdPUibTNtIk76z7TyLFZs/+mTonh6eC4ZAfVbLb5vEv+yjj/h+byOAQrnojIMiXLZdetmRZj1z+qDxPNwDcCUAkVEPSczx56+ffzvONSx/NBCLRblOhuqoc5fTn1G/vbsajjbwCxk5SMbZqRd/v2/mnvP9bejiEcey9P/9ebWuXk6QCUeRCxAP4MH66Go0geQ7APNoCUWQsYBPCLU0f8s0gAvzgxKRzmWaZ8WwhXYw6ankJNTHuoW2cEFzUxyVB+ceZ13zPIez96yGs3n0OeHhPYww8B8cpnn/KYy/Aieiml8jeBWYfScrOHp1izZUrsQKyciyrf9hqdHmOoFymVv/UoXTkXdMlPveYiX0YJ/x/+/kQz7AdeRLIoM2X2Lyi7feKpwf/5DiE0jhA0/QzQLy4cR78QOfXJMlL+F/DAOX+tEM1EYBWuB3EXaz/+wMde4c4nhYL94uXLPtnporqSHkKBk4hTP0ZPWMEavBr+kmkAx1Li+Lyn7NEyhKthHMknELyC4J/QlNkIjezFKV77MuDoO/PYwz48VuGqtjQF5Sn0zGMXffQjDz3zyNP41hlXY2aQdS4Hp+74A587tyvnguFq7AzyBV9k2PcXnkXrcRVAJJqIKq2JtmissW7p620FCiPpKmpCTQE5y5Bb8UbYEG+LJWJkKNGcGIwkmmNRMtycJMOkuSVJBgYjwy2DkYF4Y/1SDWlxcXEx2OSuvpZqXAkVFZz0w1fK16MpeavYcsOXCXG4hol+d2rq3tlXZU7lGuOwDvgwn+HOI15E02y5zpZZtiywhf1YQm0fHbTMojlsSztJj0Z/CgAA//+Ekn+I'

        sample_related = 'eAE0zDFLw0AYh/H3PS/Jm78phuggh4NkkhvK3SXFUBA0o9+iq3Tu7OCmq0t0ySA4FJxEF3c/SLX5AH4A0dLtgR88+GFhQ2WCqBq7sbMXou2ZEcRt65rLUGbA19vT6uNx6J+9jUCfzCG5UsId03QfSkY2TYmIiML5VAnbnqXo+IFNtr0cZydRKYihRR8qW0EQf7/eDi/32MOoXXc36+Vy9X499HfYRbqhxWyOFMmfLmbzEBstuqCAnE0sulDCAbJtFUrhnM3Rv+yEAxS+rr2fBD9pXO2r08a5IJLlkVEl/QYAAP//vRYyOA=='

        client = QQDocsClient()

        print("\n--- Decrypting workbook ---")
        result1 = client.decrypt_single_field(sample_workbook)
        if result1['success']:
            print(f"Raw data length: {result1['raw_length']} bytes")
            print(f"Found {len(result1['cells'])} cell values:")
            for cell in result1['cells'][:20]:
                print(f"  - {cell['text']}")

        print("\n--- Decrypting related_sheet ---")
        result2 = client.decrypt_single_field(sample_related)
        if result2['success']:
            print(f"Raw data length: {result2['raw_length']} bytes")
            print(f"Found {len(result2['cells'])} cell values:")
            for cell in result2['cells']:
                print(f"  - {cell['text']}")

        return

    # 处理HAR文件
    client = QQDocsClient()
    result = client.decrypt_from_har(har_path)

    print("\n" + "=" * 70)
    print("Results:")
    print("=" * 70)

    # 显示元数据
    if result.get('metadata'):
        print("\nDocument Metadata:")
        for k, v in result['metadata'].items():
            if v:
                print(f"  {k}: {v}")

    # 显示提取的值
    print(f"\nTotal cell values found: {len(result.get('raw_values', []))}")
    print("\nCell values:")
    for cell in result.get('raw_values', [])[:50]:
        print(f"  - {cell.get('text', cell)}")

    # 导出结果
    output_path = Path(har_path).stem + "_decrypted.json"
    client.export_to_json(result, output_path)


if __name__ == '__main__':
    main()
