"""
=============================================================================
مشروع التشفير والأمان السيبراني — CipherSphere
معمل نظرية الأعداد (Number Theory Lab)
=============================================================================
إعداد الطلاب: محمد غالب العصيمي & عرفات الكاملي
تحت إشراف الأستاذة: سبأ زمام
-----------------------------------------------------------------------------
ما درسناه:
1. فحص وتوليد الأعداد الأولية (فحص حتى √n).
2. توليد عددين أوليين عشوائيين وحساب n = p×q (تمهيد RSA).
3. GCD (خوارزمية أقليدس) و LCM.
4. خوارزمية أقليدس الموسعة (Extended Euclidean).
5. المعكوس الضربي النمطي بثلاث طرق:
   - Brute Force.
   - إقليدس الموسعة.
   - pow(a, -1, m) المدمجة في Python.
=============================================================================
"""

import math
import random


# ─── 1. فحص الأولية ──────────────────────────────────────────────────────

def is_prime(n: int) -> bool:
    """فحص أولية n بطريقة الجذر التربيعي O(√n)"""
    if n < 2:
        return False
    if n == 2:
        return True
    if n % 2 == 0:
        return False
    for i in range(3, math.isqrt(n) + 1, 2):
        if n % i == 0:
            return False
    return True


def is_prime_steps(n: int) -> str:
    """خطوات فحص الأولية للعرض"""
    lines = [
        "═" * 50,
        f"  فحص أولية: n = {n}",
        "═" * 50,
    ]
    if n < 2:
        lines.append(f"  n < 2 → ليس أولياً ✗")
        return '\n'.join(lines)
    if n == 2:
        lines.append("  n = 2 → أولي ✓")
        return '\n'.join(lines)
    if n % 2 == 0:
        lines.append(f"  {n} زوجي → ليس أولياً ✗")
        return '\n'.join(lines)

    sqrt_n = math.isqrt(n)
    lines.append(f"  √{n} ≈ {sqrt_n}  →  نفحص من 3 حتى {sqrt_n}")
    lines.append("─" * 50)
    found = False
    for i in range(3, sqrt_n + 1, 2):
        r = n % i
        if r == 0:
            lines.append(f"  {n} ÷ {i} = {n//i}  باقٍ = 0  → مُقسِّم! ليس أولياً ✗")
            found = True
            break
        else:
            lines.append(f"  {n} ÷ {i}  باقٍ = {r}  → لا يقسم")
    if not found:
        lines.append("─" * 50)
        lines.append(f"  لم يُوجد مُقسِّم → {n} عدد أولي ✓")
    return '\n'.join(lines)


# ─── 2. توليد الأعداد الأولية (غربال أراتوستينيس) ────────────────────────

def generate_primes(limit: int) -> list[int]:
    """غربال أراتوستينيس — يُعطي كل الأعداد الأولية حتى limit"""
    if limit < 2:
        return []
    sieve = bytearray([1]) * (limit + 1)
    sieve[0] = sieve[1] = 0
    for i in range(2, math.isqrt(limit) + 1):
        if sieve[i]:
            sieve[i * i::i] = bytearray(len(sieve[i * i::i]))
    return [i for i, v in enumerate(sieve) if v]


def random_prime(lo: int = 50, hi: int = 300) -> int:
    """توليد عدد أولي عشوائي في النطاق [lo, hi]"""
    candidates = [n for n in range(lo, hi + 1) if is_prime(n)]
    if not candidates:
        raise ValueError(f"لا توجد أعداد أولية في [{lo}, {hi}]")
    return random.choice(candidates)


# ─── 3. GCD و LCM ────────────────────────────────────────────────────────

def gcd(a: int, b: int) -> int:
    """القاسم المشترك الأكبر — خوارزمية أقليدس"""
    a, b = abs(a), abs(b)
    while b:
        a, b = b, a % b
    return a


def lcm(a: int, b: int) -> int:
    """المضاعف المشترك الأصغر"""
    g = gcd(a, b)
    return abs(a * b) // g if g else 0


def gcd_steps(a: int, b: int) -> str:
    """خطوات خوارزمية أقليدس"""
    lines = [
        "═" * 50,
        f"  GCD({a}, {b}) — خوارزمية أقليدس",
        "═" * 50,
    ]
    aa, bb = abs(a), abs(b)
    step = 1
    while bb:
        q, r = aa // bb, aa % bb
        lines.append(f"  الخطوة {step}: {aa} = {bb} × {q} + {r}")
        aa, bb = bb, r
        step += 1
    lines.append("─" * 50)
    lines.append(f"  gcd({a}, {b}) = {aa}")
    lines.append(f"  lcm({a}, {b}) = {lcm(a, b)}")
    return '\n'.join(lines)


# ─── 4. خوارزمية أقليدس الموسعة ─────────────────────────────────────────

def extended_gcd(a: int, b: int) -> tuple[int, int, int]:
    """Extended Euclidean: يُعيد (g, x, y) حيث a·x + b·y = g"""
    if b == 0:
        return a, 1, 0
    g, x1, y1 = extended_gcd(b, a % b)
    return g, y1, x1 - (a // b) * y1


def extended_gcd_steps(a: int, b: int) -> str:
    """خطوات Extended GCD للعرض"""
    g, x, y = extended_gcd(a, b)
    lines = [
        "═" * 55,
        f"  Extended Euclidean: gcd({a}, {b})",
        "═" * 55,
        f"  نبحث عن x, y بحيث: {a}·x + {b}·y = gcd({a},{b})",
        "─" * 55,
    ]
    aa, bb = a, b
    while bb:
        q, r = aa // bb, aa % bb
        lines.append(f"  {aa} = {bb} × {q} + {r}")
        aa, bb = bb, r
    lines.append("─" * 55)
    lines.append(f"  gcd = {g}")
    lines.append(f"  x = {x},  y = {y}")
    lines.append(f"  تحقق: {a}×{x} + {b}×{y} = {a*x + b*y} ✓")
    return '\n'.join(lines)


# ─── 5. المعكوس الضربي (ثلاث طرق) ───────────────────────────────────────

def mod_inverse_brute(a: int, m: int) -> int:
    """الطريقة ①: القوة الغاشمة — تجربة كل x من 1 إلى m-1"""
    a = a % m
    for x in range(1, m):
        if (a * x) % m == 1:
            return x
    raise ValueError(f"لا يوجد معكوس ضربي لـ {a} mod {m}  (gcd ≠ 1)")


def mod_inverse_ext(a: int, m: int) -> int:
    """الطريقة ②: إقليدس الموسعة"""
    g, x, _ = extended_gcd(a % m, m)
    if g != 1:
        raise ValueError(f"لا يوجد معكوس ضربي لـ {a} mod {m}  (gcd={g})")
    return x % m


def mod_inverse_builtin(a: int, m: int) -> int:
    """الطريقة ③: pow(a, -1, m) المدمجة في Python 3.8+"""
    try:
        return pow(a, -1, m)
    except ValueError:
        raise ValueError(f"لا يوجد معكوس ضربي لـ {a} mod {m}")


def mod_inverse_steps(a: int, m: int) -> str:
    """مقارنة الطرق الثلاث لحساب المعكوس الضربي"""
    lines = [
        "═" * 55,
        f"  المعكوس الضربي: {a}⁻¹ mod {m}",
        f"  نبحث عن x: ({a} × x) mod {m} = 1",
        "═" * 55,
    ]
    g = gcd(a, m)
    if g != 1:
        lines.append(f"  gcd({a}, {m}) = {g} ≠ 1  →  لا يوجد معكوس ✗")
        return '\n'.join(lines)

    try:
        inv1 = mod_inverse_brute(a, m)
        inv2 = mod_inverse_ext(a, m)
        inv3 = mod_inverse_builtin(a, m)
        lines += [
            f"  gcd({a}, {m}) = 1  ✓  — المعكوس موجود",
            "─" * 55,
            f"  ① Brute Force:            {a}⁻¹ mod {m} = {inv1}",
            f"  ② Extended Euclidean:     {a}⁻¹ mod {m} = {inv2}",
            f"  ③ pow({a}, -1, {m}):      {a}⁻¹ mod {m} = {inv3}",
            "─" * 55,
            f"  تحقق: {a} × {inv1} mod {m} = {(a * inv1) % m}  ✓",
        ]
    except Exception as e:
        lines.append(f"  خطأ: {e}")
    return '\n'.join(lines)


# ─── 6. تمهيد RSA (ما درسناه فقط — بدون تشفير/فك تشفير RSA) ────────────

def rsa_math_demo(p: int = None, q: int = None) -> str:
    """
    التمهيد الرياضي لـ RSA كما درسناه:
    - توليد p و q (عددان أوليان).
    - n = p × q.
    - φ(n) = (p-1)(q-1).
    - اختيار e بحيث gcd(e, φ(n)) = 1.
    - d = e⁻¹ mod φ(n).
    (دون تطبيق برمجي لخوارزمية RSA الكاملة)
    """
    if p is None:
        p = random_prime(50, 200)
    if q is None:
        q = random_prime(50, 200)
        while q == p:
            q = random_prime(50, 200)

    if not is_prime(p):
        raise ValueError(f"p={p} ليس عدداً أولياً!")
    if not is_prime(q):
        raise ValueError(f"q={q} ليس عدداً أولياً!")

    n   = p * q
    phi = (p - 1) * (q - 1)

    # أصغر e > 1 بحيث gcd(e, phi) = 1
    e = 2
    while e < phi and gcd(e, phi) != 1:
        e += 1

    d = mod_inverse_ext(e, phi)

    lines = [
        "═" * 60,
        "  التمهيد الرياضي لـ RSA — ما درسناه",
        "═" * 60,
        f"  ① اختيار عددين أوليين:",
        f"     p = {p}  →  أولي: {is_prime(p)} ✓",
        f"     q = {q}  →  أولي: {is_prime(q)} ✓",
        "─" * 60,
        f"  ② حساب n:",
        f"     n = p × q = {p} × {q} = {n}",
        "─" * 60,
        f"  ③ دالة أويلر φ(n):",
        f"     φ(n) = (p-1)(q-1) = {p-1} × {q-1} = {phi}",
        "─" * 60,
        f"  ④ اختيار e (المُعامل العام):",
        f"     e = {e}  [gcd({e}, {phi}) = {gcd(e, phi)} ✓]",
        "─" * 60,
        f"  ⑤ حساب d (المُعامل الخاص):",
        f"     d = e⁻¹ mod φ(n) = {e}⁻¹ mod {phi} = {d}",
        f"     تحقق: {e} × {d} mod {phi} = {(e*d)%phi} ✓",
        "═" * 60,
        f"  المفتاح العام  (e, n) = ({e}, {n})",
        f"  المفتاح الخاص (d, n) = ({d}, {n})",
        "─" * 60,
        "  ملاحظة: هذا تمهيد رياضي فقط.",
        "  خوارزمية RSA الكاملة (تشفير/فك تشفير) خارج نطاق المقرر.",
        "═" * 60,
    ]
    return '\n'.join(lines)
