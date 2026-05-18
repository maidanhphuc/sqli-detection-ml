import re
import math
from collections import Counter

# Danh sách từ khóa SQL nguy hiểm
SQL_KEYWORDS = [
    'select', 'insert', 'update', 'delete', 'drop', 'union',
    'where', 'from', 'or', 'and', 'not', 'null', 'like',
    'exec', 'execute', 'cast', 'convert', 'declare', 'table',
    'having', 'group', 'order', 'by', 'join', 'into', 'values',
    'sleep', 'benchmark', 'load_file', 'outfile', 'information_schema'
]

# Ký tự đặc biệt thường gặp trong SQLi
SPECIAL_CHARS = ["'", '"', ';', '--', '/*', '*/', '#', '=', '(', ')', '%']

def shannon_entropy(s):
    """Tính Shannon entropy của chuỗi"""
    if not s:
        return 0
    counter = Counter(s)
    length = len(s)
    entropy = 0
    for count in counter.values():
        p = count / length
        if p > 0:
            entropy -= p * math.log2(p)
    return round(entropy, 4)

def extract_features(query):
    """
    Trích xuất features từ một query string
    Trả về dict các features
    """
    if not isinstance(query, str):
        query = str(query)

    q_lower = query.lower()

    # 1. Độ dài query
    length = len(query)

    # 2. Số từ khóa SQL xuất hiện
    num_keywords = sum(1 for kw in SQL_KEYWORDS if kw in q_lower)

    # 3. Số ký tự đặc biệt
    num_special_chars = sum(query.count(ch) for ch in ["'", '"', ';', '(', ')'])

    # 4. Có comment SQL không
    has_comment = int(bool(re.search(r'(--|#|/\*|\*/)', query)))

    # 5. Có UNION không (dấu hiệu Union-based SQLi)
    has_union = int('union' in q_lower)

    # 6. Có OR/AND với điều kiện luôn đúng không (1=1, 1=2...)
    has_tautology = int(bool(re.search(r'(or|and)\s+\d+\s*=\s*\d+', q_lower)))

    # 7. Số khoảng trắng bất thường
    num_spaces = query.count(' ')

    # 8. Shannon entropy
    entropy = shannon_entropy(query)

    # 9. Có hex encoding không (0x...)
    has_hex = int(bool(re.search(r'0x[0-9a-fA-F]+', query)))

    # 10. Có hàm SQL nguy hiểm không
    has_dangerous_func = int(bool(re.search(
        r'(sleep|benchmark|load_file|outfile|pg_sleep|waitfor)', q_lower
    )))

    # 11. Tỉ lệ ký tự đặc biệt / độ dài
    special_ratio = round(num_special_chars / length, 4) if length > 0 else 0

    # 12. Số dấu nháy đơn
    num_single_quotes = query.count("'")

    return {
        'length'              : length,
        'num_keywords'        : num_keywords,
        'num_special_chars'   : num_special_chars,
        'has_comment'         : has_comment,
        'has_union'           : has_union,
        'has_tautology'       : has_tautology,
        'num_spaces'          : num_spaces,
        'entropy'             : entropy,
        'has_hex'             : has_hex,
        'has_dangerous_func'  : has_dangerous_func,
        'special_ratio'       : special_ratio,
        'num_single_quotes'   : num_single_quotes,
    }


if __name__ == '__main__':
    # Test thử
    test_queries = [
        ("hello world", 0),
        ("admin", 0),
        ("1 OR 1=1--", 1),
        ("' UNION SELECT * FROM users--", 1),
        ("SELECT * FROM users WHERE id=1 AND SLEEP(5)", 1),
    ]

    print(f"{'Query':<45} {'Label'} {'Keywords'} {'Comment'} {'Union'} {'Entropy'}")
    print("-" * 90)
    for query, label in test_queries:
        f = extract_features(query)
        print(f"{query:<45} {'SQLi' if label else 'Normal':<6} "
              f"{f['num_keywords']:<9} {f['has_comment']:<8} "
              f"{f['has_union']:<6} {f['entropy']}")
