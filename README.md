# 腾讯文档(QQ文档)加密分析与解密报告

## 1. 概述

本报告分析了腾讯文档(docs.qq.com)在线电子表格的数据加密方式，并提供了完整的解密方案。

## 2. 加密方式分析

### 2.1 加密链

```
原始数据 → Protocol Buffers序列化 → zlib压缩 → Base64(URL-safe)编码
```

### 2.2 各层详解

#### 第1层: Base64编码 (URL-safe变体)
- 数据位置: API响应中的 `workbook` 和 `related_sheet` 字段
- 编码方式: URL-safe Base64 (使用 `-` 和 `_` 替代 `+` 和 `/`)
- 特征: 以 `eAH` 或 `eAE` 开头 (zlib压缩后的典型特征)

#### 第2层: zlib压缩
- 魔数: `78 01` 或 `78 9c` (zlib header)
- 压缩级别: 低压缩 (01) 或默认压缩 (9c)
- 解压方法: 标准 `zlib.decompress()`

#### 第3层: Protocol Buffers
- 数据结构: 自定义的电子表格格式
- 主要字段:
  - `field 1`: 版本信息和元数据
  - `field 4-5`: 工作表定义
  - `field 5.5`: 单元格数据
  - `field 6`: 单元格值和格式

### 2.3 关键API

```
GET https://docs.qq.com/dop-api/opendoc
参数:
  - id: 文档ID (如 DSW1FaHFLUEpEWW9j)
  - tab: 工作表ID (如 BB08J2)
  - xsrf: CSRF token
  - callback: JSONP回调函数名 (clientVarsCallback)
```

响应格式: JSONP
```javascript
clientVarsCallback({
  "clientVars": {
    "collab_client_vars": {
      "initialAttributedText": {
        "text": [{
          "workbook": "<Base64编码的数据>",
          "block_datas": [{
            "related_sheet": "<Base64编码的数据>"
          }]
        }]
      }
    }
  }
})
```

## 3. 解密步骤

### 步骤1: Base64解码
```python
import base64

def decode_base64(encoded: str) -> bytes:
    # 转换URL-safe Base64为标准格式
    b64_std = encoded.replace('-', '+').replace('_', '/')
    # 补齐padding
    padding = 4 - len(b64_std) % 4
    if padding != 4:
        b64_std += '=' * padding
    return base64.b64decode(b64_std)
```

### 步骤2: zlib解压
```python
import zlib

def decompress_zlib(compressed: bytes) -> bytes:
    # 验证zlib头部 (应该以 0x78 开头)
    assert compressed[0] == 0x78
    return zlib.decompress(compressed)
```

### 步骤3: Protobuf解析
```python
def parse_protobuf(data: bytes) -> dict:
    result = {}
    pos = 0
    while pos < len(data):
        # 读取tag (varint)
        tag, pos = read_varint(data, pos)
        field_num = tag >> 3
        wire_type = tag & 0x07

        if wire_type == 2:  # Length-delimited (字符串/嵌套消息)
            length, pos = read_varint(data, pos)
            content = data[pos:pos+length]
            pos += length
            # 尝试解码为UTF-8字符串
            try:
                text = content.decode('utf-8')
                # 处理文本...
            except:
                # 递归解析嵌套消息
                parse_protobuf(content)
    return result
```

### 步骤4: 提取单元格值
从Protobuf结构中提取UTF-8字符串，筛选包含中文或有效内容的文本。

## 4. 完整代码

见附带的 `decrypt_final.py` 文件。

### 使用方法
```bash
python decrypt_final.py docs.qq.com.har
```

## 5. 测试结果

从HAR文件中成功提取以下单元格内容:
- 工作表名称: "工作表1"
- 单元格内容:
  - "测试"
  - "B的第一行"
  - "测试val"
  - "B的val"

## 6. 技术总结

| 层级 | 技术 | 说明 |
|-----|------|------|
| 传输层 | HTTPS | 传输加密 |
| API层 | JSONP | 跨域回调 |
| 编码层 | Base64 URL-safe | 二进制转文本 |
| 压缩层 | zlib | 数据压缩 |
| 序列化层 | Protocol Buffers | 结构化数据 |

### 安全性评估
- 加密强度: 低 (编码+压缩，非加密算法)
- 可逆性: 完全可逆
- 密钥需求: 无需密钥
- 难度评估: 简单

## 7. 文件说明

```
online-doc-decpy/
├── docs.qq.com.har          # 原始HAR抓包文件
├── decrypt_final.py         # 最终解密脚本
├── decrypt_qqdocs.py        # 详细版解密脚本
├── qqdocs_client.py         # 完整客户端代码
├── README.md                # 本报告
└── docs.qq.com_result.json  # 解密结果
```

## 8. 注意事项

1. 本工具仅供学习和研究目的
2. 请勿用于未经授权的数据访问
3. HAR文件中包含敏感的认证信息(Cookie, Token)，请注意保护

---
*生成日期: 2026-04-28*
