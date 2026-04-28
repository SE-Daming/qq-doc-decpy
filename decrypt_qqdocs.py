"""
腾讯文档(QQ文档)解密脚本
========================
数据格式分析：
1. API返回的数据中包含 workbook 和 related_sheet 字段
2. 这些字段是 Base64(URL-safe) 编码
3. 解码后是 zlib 压缩的数据
4. 解压后是 Protocol Buffers 格式的二进制数据
5. protobuf 包含电子表格的实际内容

加密链：原始数据 -> protobuf序列化 -> zlib压缩 -> Base64编码
"""

import base64
import zlib
import struct
import json
from typing import Any, Dict, List, Tuple, Optional

# ============================================
# Protocol Buffers 简易解析器
# ============================================

class ProtobufParser:
    """简化的Protobuf解析器，无需.proto文件"""

    WIRE_VARINT = 0
    WIRE_64BIT = 1
    WIRE_LENGTH_DELIMITED = 2
    WIRE_32BIT = 5

    def __init__(self, data: bytes):
        self.data = data
        self.pos = 0

    def read_varint(self) -> int:
        """读取变长整数"""
        result = 0
        shift = 0
        while self.pos < len(self.data):
            b = self.data[self.pos]
            self.pos += 1
            result |= (b & 0x7f) << shift
            if not (b & 0x80):
                break
            shift += 7
        return result

    def read_bytes(self, length: int) -> bytes:
        """读取指定长度的字节"""
        if self.pos + length > len(self.data):
            raise ValueError(f"读取超出范围: pos={self.pos}, length={length}, data_len={len(self.data)}")
        result = self.data[self.pos:self.pos + length]
        self.pos += length
        return result

    def parse_field(self) -> Tuple[int, int, Any]:
        """解析单个字段，返回 (field_number, wire_type, value)"""
        if self.pos >= len(self.data):
            return None, None, None

        tag = self.read_varint()
        field_number = tag >> 3
        wire_type = tag & 0x07

        if wire_type == self.WIRE_VARINT:
            value = self.read_varint()
        elif wire_type == self.WIRE_64BIT:
            value = self.read_bytes(8)
        elif wire_type == self.WIRE_LENGTH_DELIMITED:
            length = self.read_varint()
            value = self.read_bytes(length)
        elif wire_type == self.WIRE_32BIT:
            value = self.read_bytes(4)
        else:
            raise ValueError(f"未知的wire type: {wire_type}")

        return field_number, wire_type, value

    def parse_message(self) -> Dict[int, Any]:
        """解析整个消息"""
        result = {}
        while self.pos < len(self.data):
            field_number, wire_type, value = self.parse_field()
            if field_number is None:
                break

            # 尝试解析嵌套消息或字符串
            if wire_type == self.WIRE_LENGTH_DELIMITED:
                parsed_value = self._try_parse_value(value)
            elif wire_type == self.WIRE_64BIT:
                # 尝试解析为double或int64
                try:
                    parsed_value = {
                        'as_double': struct.unpack('<d', value)[0],
                        'as_int64': struct.unpack('<q', value)[0],
                        'as_uint64': struct.unpack('<Q', value)[0],
                        'raw': value.hex()
                    }
                except:
                    parsed_value = value.hex()
            elif wire_type == self.WIRE_32BIT:
                try:
                    parsed_value = {
                        'as_float': struct.unpack('<f', value)[0],
                        'as_int32': struct.unpack('<i', value)[0],
                        'as_uint32': struct.unpack('<I', value)[0],
                        'raw': value.hex()
                    }
                except:
                    parsed_value = value.hex()
            else:
                parsed_value = value

            # 处理重复字段
            if field_number in result:
                if not isinstance(result[field_number], list):
                    result[field_number] = [result[field_number]]
                result[field_number].append(parsed_value)
            else:
                result[field_number] = parsed_value

        return result

    def _try_parse_value(self, data: bytes) -> Any:
        """尝试解析length-delimited字段的值"""
        # 先尝试解析为UTF-8字符串
        try:
            text = data.decode('utf-8')
            # 检查是否是可打印字符串
            if all(c.isprintable() or c in '\n\r\t' for c in text):
                return {'type': 'string', 'value': text}
        except:
            pass

        # 尝试解析为嵌套protobuf消息
        try:
            nested_parser = ProtobufParser(data)
            nested_msg = nested_parser.parse_message()
            if nested_msg:  # 如果成功解析出字段
                return {'type': 'message', 'value': nested_msg}
        except:
            pass

        # 返回原始字节
        return {'type': 'bytes', 'value': data.hex()}


# ============================================
# 腾讯文档数据解密
# ============================================

def decode_qqdocs_data(encoded_data: str) -> dict:
    """
    解码腾讯文档的加密数据

    参数:
        encoded_data: Base64编码的压缩数据

    返回:
        解析后的字典
    """
    # 步骤1: 标准化Base64（URL-safe转标准）
    b64_std = encoded_data.replace('-', '+').replace('_', '/')

    # 补齐padding
    padding = 4 - len(b64_std) % 4
    if padding != 4:
        b64_std += '=' * padding

    # 步骤2: Base64解码
    compressed_data = base64.b64decode(b64_std)

    # 步骤3: zlib解压
    # 检查zlib魔数 (0x78)
    if compressed_data[0] != 0x78:
        raise ValueError(f"不是zlib压缩数据，首字节: {compressed_data[0]:02x}")

    decompressed_data = zlib.decompress(compressed_data)

    # 步骤4: 解析Protobuf
    parser = ProtobufParser(decompressed_data)
    parsed_data = parser.parse_message()

    return parsed_data


def extract_sheet_data(decoded_data: dict) -> dict:
    """
    从解码的数据中提取电子表格内容

    参数:
        decoded_data: 解码后的protobuf数据

    返回:
        包含单元格数据的字典
    """
    result = {
        'sheets': [],
        'version': None,
        'raw_data': decoded_data
    }

    def extract_recursive(data, path=""):
        """递归提取有意义的数据"""
        if isinstance(data, dict):
            # 检查是否是字符串类型
            if data.get('type') == 'string':
                value = data['value']
                # 检查是否包含电子表格相关内容
                if value and not value.startswith('\n'):
                    return value

            # 检查是否是消息类型
            if data.get('type') == 'message':
                return extract_recursive(data['value'], path)

            # 遍历字段
            extracted = {}
            for k, v in data.items():
                if k in ('type', 'value'):
                    continue
                extracted[k] = extract_recursive(v, f"{path}.{k}")
            return extracted

        elif isinstance(data, list):
            return [extract_recursive(item, f"{path}[{i}]") for i, item in enumerate(data)]

        return data

    result['extracted'] = extract_recursive(decoded_data)
    return result


def find_cell_values(decoded_data: dict) -> List[dict]:
    """
    从解码数据中查找单元格值

    这需要根据实际的protobuf结构来调整
    """
    cells = []

    def search_for_strings(data, context=""):
        """搜索所有字符串值"""
        if isinstance(data, dict):
            if data.get('type') == 'string':
                val = data['value']
                if val and len(val) > 0 and val.strip():
                    cells.append({
                        'context': context,
                        'value': val
                    })
            elif data.get('type') == 'message':
                search_for_strings(data['value'], context)
            else:
                for k, v in data.items():
                    if k not in ('type', 'value'):
                        search_for_strings(v, f"{context}.{k}")
        elif isinstance(data, list):
            for i, item in enumerate(data):
                search_for_strings(item, f"{context}[{i}]")

    search_for_strings(decoded_data, "root")
    return cells


# ============================================
# 主函数
# ============================================

def main():
    """示例：解析HAR文件中的数据"""
    import sys

    # 示例数据（从HAR文件中提取的workbook字段）
    sample_workbook = 'eAHsVl9oFNcanzO7Ozv58s+siXc93qtDFG/ucCOz2c3uZl4u2SSb3I1RMXsFfTtJJrvHzM7I7Kz3RrhgtS2ipFjUEsSCBYvRQrvUgCGglT5UaymkCq1EWijR1EYffKp9kZQzM4l/KS2U9qUMOeH7zm++73d+329mB8YaRIS5xiAEopuUTYrcLKLQP7AIQiqlJDMtjZxcBXD34rt3Lp26985EREGqT7yGUryIM9x2Tm4SV02j9ZgHrnE1rIQ6qO2jg5ZZNIdtaSfp0ajKh3mZlzn5Zkhs+BB9HsLXQ3A1BBcQ1KhV4QpZBEFRFEVRcI1aFRZkEYR0Op1Op+UqDIyI0tWSjEXUKgws6kqyK+NFrUoikura5UWdncloLLbbi9pb2bXPi9KxjpZY9DDywnhHW3uncnIpTKTbU62t55fCWDyRTManl8K2eFxJdM4iDn9RCY8CUAe1UN1BdDpgUWkzzeVtzAMn88Cpa0AAf2YPMXAd1M5PTc0dmJw7cHHu4MG5Ax+oq0EAfw8xcrgWqu+fffPB2/ulhQun7x8/oYZAAH8PMYpYBOHu+0fuXDqmhkFwcjaugar5t8rfTZbnx9/4/r3jqtOl3SIDuA5qs7SgFaUt2n+l7WaBGO5mjzZgvWwzBAL4s3lCmZZZkjcLRK1juS47T3EQAltGiU5cWEozcgy2w6LGkJfrLu22WK4/b5VsqjawW3vzBQtXQkWfaeop0yKGW7HXGCKsYrZk5Lwm3SWrxFLbCdlL1Xp2cwcxihhA7CrtyWsFSlTJyeY1C6+C+m06MWyS0wzNlljOHNE0dS1D7KSU4noIPWU3KqUItam7n6UD9rP7PbRAdDJK1JXs/myeEFwBwb4dUsrUqXviTm0vYafrI0aO6B5Q00sM2E1KNilQ92xZUtDZQTYTO0/Uv7GC/aPWIF4JdV1F2yJGTtNNqWtIKxa9flutUadfL9Ep08Mh0aePFljtXmLZdIS4cm4mpsnk7DRHOvKksIe4RuinRp4Z4d/FEdPUibTNtIk76z7TyLFZs/+mTonh6eC4ZAfVbLb5vEv+yjj/h+byOAQrnojIMiXLZdetmRZj1z+qDxPNwDcCUAkVEPSczx56+ffzvONSx/NBCLRblOhuqoc5fTn1G/vbsajjbwCxk5SMbZqRd/v2/mnvP9bejiEcey9P/9ebWuXk6QCUeRCxAP4MH66Go0geQ7APNoCUWQsYBPCLU0f8s0gAvzgxKRzmWaZ8WwhXYw6ankJNTHuoW2cEFzUxyVB+ceZ13zPIez96yGs3n0OeHhPYww8B8cpnn/KYy/Aieiml8jeBWYfScrOHp1izZUrsQKyciyrf9hqdHmOoFymVv/UoXTkXdMlPveYiX0YJ/x/+/kQz7AdeRLIoM2X2Lyi7feKpwf/5DiE0jhA0/QzQLy4cR78QOfXJMlL+F/DAOX+tEM1EYBWuB3EXaz/+wMde4c4nhYL94uXLPtnporqSHkKBk4hTP0ZPWMEavBr+kmkAx1Li+Lyn7NEyhKthHMknELyC4J/QlNkIjezFKV77MuDoO/PYwz48VuGqtjQF5Sn0zGMXffQjDz3zyNP41hlXY2aQdS4Hp+74A587tyvnguFq7AzyBV9k2PcXnkXrcRVAJJqIKq2JtmissW7p620FCiPpKmpCTQE5y5Bb8UbYEG+LJWJkKNGcGIwkmmNRMtycJMOkuSVJBgYjwy2DkYF4Y/1SDWlxcXEx2OSuvpZqXAkVFZz0w1fK16MpeavYcsOXCXG4hol+d2rq3tlXZU7lGuOwDvgwn+HOI15E02y5zpZZtiywhf1YQm0fHbTMojlsSztJj0Z/CgAA//+Ekn+I'

    sample_related_sheet = 'eAE0zDFLw0AYh/H3PS/Jm78phuggh4NkkhvK3SXFUBA0o9+iq3Tu7OCmq0t0ySA4FJxEF3c/SLX5AH4A0dLtgR88+GFhQ2WCqBq7sbMXou2ZEcRt65rLUGbA19vT6uNx6J+9jUCfzCG5UsId03QfSkY2TYmIiML5VAnbnqXo+IFNtr0cZydRKYihRR8qW0EQf7/eDi/32MOoXXc36+Vy9X499HfYRbqhxWyOFMmfLmbzEBstuqCAnE0sulDCAbJtFUrhnM3Rv+yEAxS+rr2fBD9pXO2r08a5IJLlkVEl/QYAAP//vRYyOA=='

    print("=" * 60)
    print("Tencent Docs (QQ Docs) Data Decrypt Tool")
    print("=" * 60)

    print("\n[1] Decode workbook data...")
    try:
        workbook_data = decode_qqdocs_data(sample_workbook)
        print("    [OK] Decode success!")

        # 提取单元格值
        cells = find_cell_values(workbook_data)
        print(f"    Found {len(cells)} text values")

        # 显示部分内容
        print("\n    Some text content:")
        for cell in cells[:20]:
            if len(cell['value']) > 2 and cell['value'].strip():
                print(f"      - {cell['value'][:50]}")
    except Exception as e:
        print(f"    [FAIL] Decode error: {e}")

    print("\n[2] Decode related_sheet data...")
    try:
        related_data = decode_qqdocs_data(sample_related_sheet)
        print("    [OK] Decode success!")

        cells = find_cell_values(related_data)
        print(f"    Found {len(cells)} text values")

        for cell in cells[:10]:
            if len(cell['value']) > 2 and cell['value'].strip():
                print(f"      - {cell['value'][:50]}")
    except Exception as e:
        print(f"    [FAIL] Decode error: {e}")

    print("\n" + "=" * 60)
    print("Decryption process summary:")
    print("  1. Base64 decode (URL-safe)")
    print("  2. zlib decompress")
    print("  3. Protobuf parse")
    print("=" * 60)


if __name__ == '__main__':
    main()
