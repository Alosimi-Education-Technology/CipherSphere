"""
=============================================================================
CipherSphere — معمل التشفير والأمان السيبراني
الواجهة الرئيسية (Main GUI) — PyQt6
نظام الأنماط المتكامل: النمط السيبراني الليلي (Dark) / النمط الأبيض النهاري (Light)
=============================================================================
إعداد الطلاب: محمد غالب العصيمي & عرفات الكاملي
تحت إشراف الأستاذة: سبأ زمام
القسم: تقنية المعلومات & الأمن السيبراني
=============================================================================
"""

import os
import sys
import math
import base64
from PyQt6.QtWidgets import (
    QApplication, QMainWindow, QWidget, QVBoxLayout, QHBoxLayout,
    QGridLayout, QLabel, QPushButton, QTextEdit, QLineEdit, QComboBox,
    QSpinBox, QSlider, QFrame, QMessageBox, QScrollArea, QStackedWidget,
    QTabWidget,
)
from PyQt6.QtCore import Qt
from PyQt6.QtGui import QFont, QColor, QPalette

# ── استيراد كافة وحدات التشفير من حزمة ciphers ──────────────────────────
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from ciphers import (
    caesar, multiplicative, affine, vigenere, autokey, running_key,
    playfair, rail_fence, keyed_permutation, combined_transposition,
    des_cipher, aes_cipher, hashing_encoding, number_theory_lab, hill, vernam_xor,
)

# ═══════════════════════════════════════════════════════════════════════════
# ① نظام الأنماط الشامل (Dynamic Theme Registry: Dark Mode & Light Mode)
# ═══════════════════════════════════════════════════════════════════════════
THEMES = {
    "dark": {
        "name": "dark",
        "bg": "#0B1120",
        "panel_bg": "#0F172A",
        "border": "#1E293B",
        "card_bg": "#0F172A",
        "card_bg_alt": "#1E293B",
        "card_border": "#334155",
        "text_main": "#F8FAFC",
        "text_sub": "#CBD5E1",
        "text_muted": "#64748B",
        "input_bg": "#020617",
        "input_border": "#334155",
        "steps_bg": "#050911",
        "steps_text": "#F8FAFC",
        "cyan": "#38BDF8",
        "cyan_bg": "#0C4A6E",
        "green": "#34D399",
        "green_bg": "#064E3B",
        "red": "#F87171",
        "red_bg": "#7F1D1D",
        "purple": "#A78BFA",
        "purple_bg": "#4C1D95",
        "amber": "#FBBF24",
        "amber_bg": "#78350F",
        "btn_theme_txt": "☀️ النمط الأبيض (Light Mode)",
        "status_bg": "#064E3B",
        "status_fg": "#34D399",
    },
    "light": {
        "name": "light",
        "bg": "#F1F5F9",
        "panel_bg": "#FFFFFF",
        "border": "#CBD5E1",
        "card_bg": "#FFFFFF",
        "card_bg_alt": "#F8FAFC",
        "card_border": "#CBD5E1",
        "text_main": "#0F172A",
        "text_sub": "#334155",
        "text_muted": "#64748B",
        "input_bg": "#FFFFFF",
        "input_border": "#CBD5E1",
        "steps_bg": "#0F172A",
        "steps_text": "#F8FAFC",
        "cyan": "#0284C7",
        "cyan_bg": "#E0F2FE",
        "green": "#059669",
        "green_bg": "#D1FAE5",
        "red": "#DC2626",
        "red_bg": "#FEE2E2",
        "purple": "#7C3AED",
        "purple_bg": "#EDE9FE",
        "amber": "#D97706",
        "amber_bg": "#FEF3C7",
        "btn_theme_txt": "🌙 النمط الليلي (Dark Mode)",
        "status_bg": "#D1FAE5",
        "status_fg": "#059669",
    },
}

FONT_MONO = "Consolas, 'Courier New', monospace"
FONT_SANS = "'Segoe UI', Tahoma, Geneva, sans-serif"

# ═══════════════════════════════════════════════════════════════════════════
# ② خريطة الخوارزميات (Sidebar Navigation Data)
# ═══════════════════════════════════════════════════════════════════════════
CIPHER_GROUPS = [
    ("شفرات الاستبدال", "SUBSTITUTION", [
        ("قيصر (Caesar)",           "caesar",         "Caesar Shift Cipher",       "#0284C7"),
        ("الضرب (Multiplicative)",  "multiplicative",  "Multiplicative Cipher", "#0284C7"),
        ("أفاين (Affine)",          "affine",          "Affine Cipher",         "#0284C7"),
        ("هيل 2×2 (Hill Cipher)",   "hill",            "Hill Matrix 2×2",       "#0284C7"),
        ("فيجينير (Vigenère)",      "vigenere",        "Vigenère Cipher",       "#0284C7"),
        ("مفتاح تلقائي (Auto-Key)", "autokey",         "Auto-Key Cipher",       "#0284C7"),
        ("مفتاح جاري (Running Key)", "running_key",     "Running Key Cipher",    "#0284C7"),
        ("بلاي فير (Playfair)",     "playfair",        "Playfair 5×5 Matrix",   "#0284C7"),
    ]),
    ("شفرات التبديل", "TRANSPOSITION", [
        ("سياج السكة (Rail Fence)", "rail_fence",      "Rail Fence Cipher",     "#7C3AED"),
        ("تبديل بمفتاح (Keyed)",     "keyed_perm",      "Keyed Permutation",     "#7C3AED"),
        ("التكليف المدمج (Combined)","combined",        "Combined Transposition", "#7C3AED"),
    ]),
    ("الشفرات الحديثة والمختبر", "MODERN_LAB", [
        ("معيار DES",               "des",             "DES Cipher (64-bit)",   "#D97706"),
        ("معيار AES-128",           "aes",             "AES-128 (128-bit)",     "#D97706"),
        ("فيرنام / XOR (Vernam OTP)","vernam",          "Vernam XOR / One-Time Pad", "#D97706"),
        ("الهاش والترميز",          "hash_encode",     "Hashing & Encoding",    "#059669"),
        ("تحليل التردد والإنتروبي", "freq_entropy",    "Frequency & Entropy Visualizer", "#059669"),
        ("معمل نظرية الأعداد",      "num_theory",      "Number Theory & RSA",   "#059669"),
    ]),
]


# ═══════════════════════════════════════════════════════════════════════════
# ③ دوال مساعدة للبناء البصري
# ═══════════════════════════════════════════════════════════════════════════

def make_label(text, color="#0F172A", size=12, bold=False, align=Qt.AlignmentFlag.AlignLeft):
    lbl = QLabel(text)
    lbl.setAlignment(align)
    weight = "700" if bold else "400"
    lbl.setStyleSheet(f"color:{color};font-size:{size}px;font-weight:{weight};background:transparent;")
    return lbl


def make_line_edit(placeholder="", text=""):
    le = QLineEdit(text)
    le.setPlaceholderText(placeholder)
    le.setStyleSheet(
        f"background:#FFFFFF;color:#0F172A;border:1.5px solid #CBD5E1;"
        f"border-radius:6px;padding:7px 11px;font-size:13px;font-family:{FONT_MONO};"
    )
    return le


def make_spinbox(lo=2, hi=20, val=3):
    sb = QSpinBox()
    sb.setRange(lo, hi)
    sb.setValue(val)
    sb.setStyleSheet(
        f"QSpinBox{{background:#FFFFFF;color:#0F172A;border:1.5px solid #CBD5E1;"
        f"border-radius:6px;padding:5px 10px;font-size:13px;font-weight:700;}}"
        f"QSpinBox::up-button, QSpinBox::down-button{{width:18px;background:#F8FAFC;border:none;}}"
    )
    return sb


def make_button(text, bg_color="#0284C7", text_color="#FFFFFF", size=13, bold=True):
    btn = QPushButton(text)
    weight = "700" if bold else "500"
    btn.setCursor(Qt.CursorShape.PointingHandCursor)
    btn.setStyleSheet(
        f"QPushButton{{background:{bg_color};color:{text_color};border:none;"
        f"border-radius:6px;padding:8px 18px;font-size:{size}px;font-weight:{weight};}}"
        f"QPushButton:hover{{background:{bg_color}DD;}}"
        f"QPushButton:pressed{{background:{bg_color}BB;}}"
    )
    return btn


def make_card_frame(bg="#FFFFFF", border="#CBD5E1", radius=8):
    f = QFrame()
    f.setStyleSheet(
        f"QFrame{{background:{bg};border:1px solid {border};border-radius:{radius}px;}}"
    )
    return f


def make_badge(text, bg="#E0F2FE", fg="#0284C7", bold=True):
    lbl = QLabel(text)
    lbl.setAlignment(Qt.AlignmentFlag.AlignCenter)
    w = "700" if bold else "500"
    lbl.setStyleSheet(
        f"background:{bg};color:{fg};border:1px solid {fg}44;border-radius:4px;"
        f"padding:3px 8px;font-size:11px;font-weight:{w};"
    )
    return lbl


def separator(color="#CBD5E1"):
    line = QFrame()
    line.setFrameShape(QFrame.Shape.HLine)
    line.setStyleSheet(f"color:{color};background:{color};border:none;max-height:1px;")
    return line


def grid_cell_style(bg="#F8FAFC", border="#CBD5E1", fg="#0F172A"):
    return (
        f"background:{bg};color:{fg};border:1px solid {border};"
        f"border-radius:5px;padding:4px;font-size:14px;font-weight:700;"
        f"text-align:center;font-family:{FONT_MONO};"
    )


# ═══════════════════════════════════════════════════════════════════════════
# ④ اللوحات التفاعلية الديناميكية لكل خوارزمية (Interactive Cipher Panels)
# ═══════════════════════════════════════════════════════════════════════════

class CaesarPanel(QWidget):
    def __init__(self):
        super().__init__()
        self.setStyleSheet("background:transparent;")
        main_layout = QVBoxLayout(self)
        main_layout.setContentsMargins(0, 0, 0, 0)
        main_layout.setSpacing(10)

        controls_row = QHBoxLayout()
        controls_row.setSpacing(12)
        controls_row.addWidget(make_label("مقدار الإزاحة k (Shift Value):", "#0F172A", 12, True))
        
        self.shift_slider = QSlider(Qt.Orientation.Horizontal)
        self.shift_slider.setRange(0, 25)
        self.shift_slider.setValue(3)
        self.shift_slider.setStyleSheet(
            "QSlider::groove:horizontal{height:6px;background:#E2E8F0;border-radius:3px;}"
            "QSlider::sub-page:horizontal{background:#0284C7;border-radius:3px;}"
            "QSlider::handle:horizontal{background:#38BDF8;border:1px solid #0284C7;width:16px;margin:-5px 0;border-radius:8px;}"
        )
        controls_row.addWidget(self.shift_slider, 1)

        self.shift_spin = make_spinbox(0, 25, 3)
        self.shift_spin.setFixedWidth(65)
        controls_row.addWidget(self.shift_spin)

        self.shift_slider.valueChanged.connect(self.shift_spin.setValue)
        self.shift_spin.valueChanged.connect(self.shift_slider.setValue)
        self.shift_slider.valueChanged.connect(self._update_ruler)

        self.bf_btn = make_button("☠ الكسر بالقوة الغاشمة (Brute-Force)", "#DC2626", "#FFFFFF", 12)
        controls_row.addWidget(self.bf_btn)
        main_layout.addLayout(controls_row)

        ruler_card = make_card_frame("#F8FAFC", "#CBD5E1", 8)
        ruler_layout = QVBoxLayout(ruler_card)
        ruler_layout.setContentsMargins(10, 8, 10, 8)
        ruler_layout.setSpacing(4)
        
        ruler_header = QHBoxLayout()
        ruler_header.addWidget(make_label("مسطرة الأبجدية المتقابلة (Alphabet Shift Ruler)", "#0284C7", 11, True))
        self.formula_lbl = make_label("C = (x + 3) mod 26", "#64748B", 11, True)
        ruler_header.addStretch()
        ruler_header.addWidget(self.formula_lbl)
        ruler_layout.addLayout(ruler_header)

        self.ruler_plain_lbl = QLabel()
        self.ruler_plain_lbl.setStyleSheet(f"font-family:{FONT_MONO};font-size:12px;color:#334155;font-weight:700;")
        self.ruler_cipher_lbl = QLabel()
        self.ruler_cipher_lbl.setStyleSheet(f"font-family:{FONT_MONO};font-size:12px;color:#0284C7;font-weight:700;")
        
        ruler_layout.addWidget(self.ruler_plain_lbl)
        ruler_layout.addWidget(self.ruler_cipher_lbl)
        main_layout.addWidget(ruler_card)

        self._update_ruler(3)

    def _update_ruler(self, k):
        plain = " ".join(chr(65 + i) for i in range(26))
        cipher = " ".join(chr(65 + (i + k) % 26) for i in range(26))
        self.ruler_plain_lbl.setText( f"الأصل:  {plain}")
        self.ruler_cipher_lbl.setText(f"المشفر: {cipher}")
        self.formula_lbl.setText(f"تشفير: C = (x + {k}) mod 26  |  فك: P = (x - {k}) mod 26")

    def get_shift(self): return self.shift_spin.value()


class MultiplicativePanel(QWidget):
    def __init__(self):
        super().__init__()
        self.setStyleSheet("background:transparent;")
        layout = QHBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(12)

        ctrl_card = make_card_frame("#F8FAFC", "#CBD5E1", 8)
        cl = QVBoxLayout(ctrl_card)
        cl.setContentsMargins(10, 8, 10, 8)
        cl.addWidget(make_label("المعامل الضربي a (Multiplicative Key)", "#0F172A", 11, True))
        self.key_a = make_spinbox(1, 25, 7)
        self.key_a.valueChanged.connect(self._update_info)
        cl.addWidget(self.key_a)
        layout.addWidget(ctrl_card)

        info_card = make_card_frame("#F8FAFC", "#CBD5E1", 8)
        il = QVBoxLayout(info_card)
        il.setContentsMargins(12, 8, 12, 8)
        il.setSpacing(4)
        
        self.status_badge = make_badge("فحص الصلاحية", "#D1FAE5", "#059669")
        self.gcd_lbl      = make_label("", "#0F172A", 12, True)
        self.inv_lbl      = make_label("", "#334155", 11)
        
        top_row = QHBoxLayout()
        top_row.addWidget(make_label("شرط الصلاحية: gcd(a, 26) = 1", "#0284C7", 12, True))
        top_row.addStretch()
        top_row.addWidget(self.status_badge)
        
        il.addLayout(top_row)
        il.addWidget(self.gcd_lbl)
        il.addWidget(self.inv_lbl)
        layout.addWidget(info_card, 1)

        self._update_info(7)

    def _update_info(self, val):
        a = self.key_a.value()
        g = math.gcd(a, 26)
        if g == 1:
            try:
                inv = multiplicative.mod_inverse(a)
                self.status_badge.setText("✓ المفتاح صالح ومستوفي الشرط")
                self.status_badge.setStyleSheet("background:#D1FAE5;color:#059669;border:1px solid #05966944;border-radius:4px;padding:3px 8px;font-weight:700;")
                self.gcd_lbl.setText(f"gcd({a}, 26) = 1  |  المعكوس الضربي: a⁻¹ mod 26 = {inv}")
                self.inv_lbl.setText(f"التشفير: C(x) = ({a} × x) mod 26  │  فك التشفير: P(x) = ({inv} × C) mod 26")
            except Exception:
                pass
        else:
            self.status_badge.setText("✗ المفتاح غير صالح (غير أولي نسبياً مع 26)")
            self.status_badge.setStyleSheet("background:#FEE2E2;color:#DC2626;border:1px solid #DC262644;border-radius:4px;padding:3px 8px;font-weight:700;")
            self.gcd_lbl.setText(f"gcd({a}, 26) = {g}  ≠ 1")
            self.inv_lbl.setText("لا يوجد معكوس ضربي! يسبب هذا المفتاح فقدان البيانات عند التشفير.")

    def get_a(self): return self.key_a.value()


class AffinePanel(QWidget):
    def __init__(self):
        super().__init__()
        self.setStyleSheet("background:transparent;")
        layout = QHBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(12)

        ctrl_card = make_card_frame("#F8FAFC", "#CBD5E1", 8)
        cl = QHBoxLayout(ctrl_card)
        cl.setContentsMargins(10, 8, 10, 8)
        
        ca = QVBoxLayout()
        ca.addWidget(make_label("المعامل الضربي a:", "#0F172A", 11, True))
        self.key_a = make_spinbox(1, 25, 7)
        self.key_a.valueChanged.connect(self._update_info)
        ca.addWidget(self.key_a)
        cl.addLayout(ca)

        cb = QVBoxLayout()
        cb.addWidget(make_label("المعامل الجمعي b:", "#0F172A", 11, True))
        self.key_b = make_spinbox(0, 25, 5)
        self.key_b.valueChanged.connect(self._update_info)
        cb.addWidget(self.key_b)
        cl.addLayout(cb)
        layout.addWidget(ctrl_card)

        info_card = make_card_frame("#F8FAFC", "#CBD5E1", 8)
        il = QVBoxLayout(info_card)
        il.setContentsMargins(12, 8, 12, 8)
        
        self.status_badge = make_badge("حالة المفتاح", "#D1FAE5", "#059669")
        self.eq_lbl       = make_label("", "#0284C7", 12, True)
        self.inv_eq_lbl   = make_label("", "#334155", 11)

        tr = QHBoxLayout()
        tr.addWidget(make_label("معادلة أفاين: C = (a·x + b) mod 26", "#7C3AED", 11, True))
        tr.addStretch()
        tr.addWidget(self.status_badge)
        il.addLayout(tr)
        il.addWidget(self.eq_lbl)
        il.addWidget(self.inv_eq_lbl)
        layout.addWidget(info_card, 1)

        self._update_info()

    def _update_info(self, val=None):
        a = self.key_a.value()
        b = self.key_b.value()
        g = math.gcd(a, 26)
        if g == 1:
            try:
                inv = affine.mod_inverse(a)
                self.status_badge.setText(f"✓ gcd({a}, 26) = 1 (a⁻¹ = {inv})")
                self.status_badge.setStyleSheet("background:#D1FAE5;color:#059669;border:1px solid #05966944;border-radius:4px;padding:3px 8px;font-weight:700;")
                self.eq_lbl.setText(f"التشفير:  C(x) = ({a}·x + {b}) mod 26")
                self.inv_eq_lbl.setText(f"فك التشفير: P(x) = {inv}·(C - {b}) mod 26")
            except Exception:
                pass
        else:
            self.status_badge.setText(f"✗ غير صالح: gcd({a}, 26) = {g}")
            self.status_badge.setStyleSheet("background:#FEE2E2;color:#DC2626;border:1px solid #DC262644;border-radius:4px;padding:3px 8px;font-weight:700;")
            self.eq_lbl.setText("المعامل الضربي a ليس له معكوس نمطي!")
            self.inv_eq_lbl.setText("يرجى اختيار قيمة لـ a تحقق gcd(a, 26) = 1.")

    def get_a(self): return self.key_a.value()
    def get_b(self): return self.key_b.value()


class VigenerePanel(QWidget):
    def __init__(self, label="الكلمة المفتاحية (Keyword Key)"):
        super().__init__()
        self.setStyleSheet("background:transparent;")
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(8)

        row = QHBoxLayout()
        row.addWidget(make_label(label, "#0F172A", 11, True))
        self.key_input = make_line_edit("أدخل الكلمة المفتاحية...", "SECRET")
        row.addWidget(self.key_input, 1)
        layout.addLayout(row)

        tracker_card = make_card_frame("#F8FAFC", "#CBD5E1", 8)
        tl = QVBoxLayout(tracker_card)
        tl.setContentsMargins(10, 6, 10, 6)
        tl.addWidget(make_label("متتبع تيار المفتاح الدوري (Key Stream Tracker)", "#7C3AED", 11, True))
        self.tracker_text = QLabel("أدخل نصاً في صندوق الإدخال واضغط تنفيذ لعرض محاذاة المفتاح الدوري...")
        self.tracker_text.setWordWrap(True)
        self.tracker_text.setStyleSheet(f"color:#334155;font-size:11px;font-family:{FONT_MONO};background:transparent;")
        tl.addWidget(self.tracker_text)
        layout.addWidget(tracker_card)

    def get_key(self): return self.key_input.text()

    def update_tracker(self, text, key, n=35):
        if not text or not key: return
        plain = ''.join(c.upper() for c in text if c.isalpha() and c.isascii())
        key_clean = ''.join(c.upper() for c in key if c.isalpha() and c.isascii())
        if not plain or not key_clean: return
        parts = [f"{plain[i]}⊕{key_clean[i % len(key_clean)]}" for i in range(min(len(plain), n))]
        self.tracker_text.setText("  →  ".join(parts) + (" ..." if len(plain) > n else ""))


class AutoKeyPanel(QWidget):
    def __init__(self):
        super().__init__()
        self.setStyleSheet("background:transparent;")
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(8)

        row = QHBoxLayout()
        row.addWidget(make_label("بذرة المفتاح (Seed Key):", "#0F172A", 11, True))
        self.seed_input = make_line_edit("أدخل الكلمة البذرة...", "KEY")
        row.addWidget(self.seed_input, 1)
        layout.addLayout(row)

        info_card = make_card_frame("#F8FAFC", "#CBD5E1", 8)
        il = QVBoxLayout(info_card)
        il.setContentsMargins(10, 6, 10, 6)
        il.addWidget(make_label("خوارزمية المفتاح التلقائي: تمديد المفتاح باستخدام أحرف النص الأصلي نفسه", "#0284C7", 11, True))
        self.tracker_text = QLabel("مذكرة تيار المفتاح: Seed + Plaintext Stream")
        self.tracker_text.setWordWrap(True)
        self.tracker_text.setStyleSheet(f"color:#334155;font-size:11px;font-family:{FONT_MONO};")
        il.addWidget(self.tracker_text)
        layout.addWidget(info_card)

    def get_seed(self): return self.seed_input.text()

    def update_tracker(self, text, is_dec=False):
        seed = self.seed_input.text()
        try:
            pairs = autokey.get_keystream(text, seed, is_dec)
            parts = [f"{p}+{k}={'%c'%(c+65)}" for p, k, c in pairs[:20]]
            self.tracker_text.setText("متتبع التيار: " + "  ".join(parts))
        except Exception:
            pass


class RunningKeyPanel(QWidget):
    def __init__(self):
        super().__init__()
        self.setStyleSheet("background:transparent;")
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(8)

        row = QHBoxLayout()
        row.addWidget(make_label("نص المفتاح الجاري (Long Text Key):", "#0F172A", 11, True))
        self.key_input = make_line_edit(
            "أدخل نصاً كتابياً طويلاً كمفتاح (يجب أن يساوي أو يفوق طول النص الأصلي)...",
            "THERUNNINGKEYMUSTBELONGERTHANORSAMELENGTHASTHEPLAINTEXT"
        )
        row.addWidget(self.key_input, 1)
        layout.addLayout(row)

        info_card = make_card_frame("#F8FAFC", "#CBD5E1", 8)
        il = QVBoxLayout(info_card)
        il.setContentsMargins(10, 6, 10, 6)
        il.addWidget(make_label("المفتاح الجاري: مفتاح غني وغير متكرر (Non-Repeating Key Stream)", "#D97706", 11, True))
        self.len_lbl = make_label("طول المفتاح: 55 حرفاً  |  طول النص: —", "#334155", 11)
        il.addWidget(self.len_lbl)
        layout.addWidget(info_card)

    def get_key(self): return self.key_input.text()

    def update_len(self, text_len):
        k_len = len([c for c in self.key_input.text() if c.isalpha()])
        valid = k_len >= text_len
        mark = "✓ كافٍ" if valid else "✗ غير كافٍ (أقصر من النص)"
        color = "#059669" if valid else "#DC2626"
        self.len_lbl.setText(f"طول المفتاح الحالي: {k_len} حرفاً  |  طول النص الأصلي: {text_len} حرفاً  —  {mark}")
        self.len_lbl.setStyleSheet(f"color:{color};font-weight:700;font-size:11px;")


class PlayfairPanel(QWidget):
    def __init__(self):
        super().__init__()
        self.setStyleSheet("background:transparent;")
        layout = QHBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(12)

        left = QVBoxLayout()
        left.addWidget(make_label("الكلمة المفتاحية (Playfair Key):", "#0F172A", 11, True))
        self.key_input = make_line_edit("أدخل المفتاح...", "MONARCHY")
        self.key_input.textChanged.connect(self._refresh_grid)
        left.addWidget(self.key_input)

        rules_card = make_card_frame("#F8FAFC", "#CBD5E1", 8)
        rl = QVBoxLayout(rules_card)
        rl.setContentsMargins(8, 6, 8, 6)
        rl.setSpacing(3)
        rl.addWidget(make_label("قواعد Playfair الثلاث:", "#7C3AED", 11, True))
        rl.addWidget(make_label("1. نفس الصف: إزاحة لليمين (فك: لليسار)", "#334155", 10))
        rl.addWidget(make_label("2. نفس العمود: إزاحة للأسفل (فك: للأعلى)", "#334155", 10))
        rl.addWidget(make_label("3. مستطيل: استبدال تقاطعات الأعمدة", "#334155", 10))
        rl.addWidget(make_label("• دمج (I/J) في خانة واحدة  • حشو التكرار بـ X", "#64748B", 10))
        left.addWidget(rules_card)
        layout.addLayout(left, 1)

        grid_card = make_card_frame("#F8FAFC", "#CBD5E1", 8)
        gl = QVBoxLayout(grid_card)
        gl.setContentsMargins(8, 6, 8, 6)
        gl.setSpacing(2)
        gl.addWidget(make_label("مصفوفة Playfair الحية (5×5 Matrix)", "#7C3AED", 11, True, Qt.AlignmentFlag.AlignCenter))

        grid_w = QWidget()
        grid_l = QGridLayout(grid_w)
        grid_l.setSpacing(3)
        
        self.grid_cells = []
        for r in range(5):
            row_cells = []
            for c in range(5):
                cell = QLabel("•")
                cell.setFixedSize(34, 30)
                cell.setAlignment(Qt.AlignmentFlag.AlignCenter)
                cell.setStyleSheet(grid_cell_style("#FFFFFF", "#CBD5E1", "#0F172A"))
                grid_l.addWidget(cell, r, c)
                row_cells.append(cell)
            self.grid_cells.append(row_cells)

        gl.addWidget(grid_w)
        layout.addWidget(grid_card)
        self._refresh_grid("MONARCHY")

    def _refresh_grid(self, key):
        try:
            grid, _ = playfair.generate_matrix(key or "A")
            for r in range(5):
                for c in range(5):
                    self.grid_cells[r][c].setText(grid[r][c])
        except Exception:
            pass

    def get_key(self): return self.key_input.text()


class RailFencePanel(QWidget):
    def __init__(self):
        super().__init__()
        self.setStyleSheet("background:transparent;")
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(8)

        top = QHBoxLayout()
        top.addWidget(make_label("عدد السكك المتموجة (Rails Count):", "#0F172A", 11, True))
        self.rails = make_spinbox(2, 10, 3)
        self.rails.valueChanged.connect(self._refresh_preview)
        top.addWidget(self.rails)
        top.addStretch()
        layout.addLayout(top)

        preview_card = make_card_frame("#F8FAFC", "#CBD5E1", 8)
        pl = QVBoxLayout(preview_card)
        pl.setContentsMargins(10, 6, 10, 6)
        pl.addWidget(make_label("معاينة التعرج البصري (Zig-Zag Visual Path Preview)", "#7C3AED", 11, True))
        self.preview_lbl = QLabel()
        self.preview_lbl.setStyleSheet(f"color:#334155;font-family:{FONT_MONO};font-size:11px;background:transparent;")
        pl.addWidget(self.preview_lbl)
        layout.addWidget(preview_card)

        self._refresh_preview(3)

    def _refresh_preview(self, val=None):
        r = self.rails.value()
        sample = "CIPHERSPHERELAB"
        fence = [[" " for _ in range(len(sample))] for _ in range(r)]
        row, step = 0, 1
        for i, ch in enumerate(sample):
            fence[row][i] = ch
            if row == 0: step = 1
            elif row == r - 1: step = -1
            row += step
        lines = [f"Rail {idx+1}:  {''.join(row_chars)}" for idx, row_chars in enumerate(fence)]
        self.preview_lbl.setText("\n".join(lines))

    def get_rails(self): return self.rails.value()


class KeyedPermutationPanel(QWidget):
    def __init__(self):
        super().__init__()
        self.setStyleSheet("background:transparent;")
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(8)

        row = QHBoxLayout()
        row.addWidget(make_label("المفتاح الحرفي (Keyword):", "#0F172A", 11, True))
        self.key_input = make_line_edit("أدخل كلمة التبديل...", "SECURITY")
        self.key_input.textChanged.connect(self._update_perm)
        row.addWidget(self.key_input, 1)
        layout.addLayout(row)

        info_card = make_card_frame("#F8FAFC", "#CBD5E1", 8)
        il = QVBoxLayout(info_card)
        il.setContentsMargins(10, 6, 10, 6)
        self.order_lbl = make_label("ترتيب قراءة الأعمدة: —", "#0F172A", 11, True)
        self.inv_lbl   = make_label("التبديل العكسي لفك التشفير: —", "#334155", 11)
        il.addWidget(self.order_lbl)
        il.addWidget(self.inv_lbl)
        layout.addWidget(info_card)

        self._update_perm("SECURITY")

    def _update_perm(self, key=None):
        k = self.key_input.text().strip()
        k_clean = ''.join(c for c in k if c.isalpha())
        if not k_clean: return
        try:
            order = keyed_permutation._get_column_order(k_clean)
            inv   = keyed_permutation.get_inverse_permutation(k_clean)
            self.order_lbl.setText(f"ترتيب الأعمدة حسب الأبجدية للمفتاح [{k_clean.upper()}]:  {order}")
            self.inv_lbl.setText(  f"التبديل العكسي المستخدم لفك التشفير (Inverse Permutation):  {inv}")
        except Exception:
            pass

    def get_key(self): return self.key_input.text()


class CombinedPanel(QWidget):
    def __init__(self):
        super().__init__()
        self.setStyleSheet("background:transparent;")
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(8)

        cols = QHBoxLayout()
        c1 = make_card_frame("#F8FAFC", "#CBD5E1", 8)
        l1 = QHBoxLayout(c1)
        l1.setContentsMargins(8, 6, 8, 6)
        l1.addWidget(make_label("المرحلة ① (Rail Fence):", "#7C3AED", 11, True))
        self.rails = make_spinbox(2, 10, 3)
        l1.addWidget(self.rails)
        cols.addWidget(c1)

        c2 = make_card_frame("#F8FAFC", "#CBD5E1", 8)
        l2 = QHBoxLayout(c2)
        l2.setContentsMargins(8, 6, 8, 6)
        l2.addWidget(make_label("المرحلة ② (Keyed Permutation):", "#7C3AED", 11, True))
        self.key_input = make_line_edit("المفتاح...", "CRYPTO")
        l2.addWidget(self.key_input, 1)
        cols.addWidget(c2)
        layout.addLayout(cols)

        flow_card = make_card_frame("#F8FAFC", "#CBD5E1", 8)
        fl = QVBoxLayout(flow_card)
        fl.setContentsMargins(10, 6, 10, 6)
        fl.addWidget(make_label("مخطط تدفق التكليف المدمج (Transposition Pipeline)", "#D97706", 11, True))
        self.inter_lbl = QLabel("المدخل ──[ Rail Fence ]──> الناتج الوسيط ──[ Keyed Permutation ]──> الناتج النهائي")
        self.inter_lbl.setStyleSheet(f"color:#334155;font-family:{FONT_MONO};font-size:11px;")
        fl.addWidget(self.inter_lbl)
        layout.addWidget(flow_card)

    def get_rails(self): return self.rails.value()
    def get_key(self): return self.key_input.text()
    def set_intermediate(self, text):
        self.inter_lbl.setText(f"المدخل ──[ Rail Fence ]──> الناتج الوسيط: [{text}] ──[ Keyed Permutation ]──> النتيجة الفعالة")


class DESPanel(QWidget):
    def __init__(self):
        super().__init__()
        self.setStyleSheet("background:transparent;")
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(8)

        row = QHBoxLayout()
        row.addWidget(make_label("كلمة المرور / المفتاح (8 بايت / أحرف):", "#0F172A", 11, True))
        self.pw_input = make_line_edit("أدخل 8 أحرف...", "MYDESKEY")
        row.addWidget(self.pw_input, 1)
        layout.addLayout(row)

        info_card = make_card_frame("#F8FAFC", "#CBD5E1", 8)
        il = QVBoxLayout(info_card)
        il.setContentsMargins(10, 6, 10, 6)
        il.addWidget(make_label("DES — Data Encryption Standard (Feistel Architecture)", "#D97706", 11, True))
        il.addWidget(make_label("• حجم الكتلة: 64-bit  • حجم المفتاح: 64-bit (56-bit فعلي)  • النمط: CBC + PKCS7", "#334155", 10))
        il.addWidget(make_label("• المسار الداخلي: IP → 16 جولة Feistel (E-Expansion, 8 S-Boxes, P-Box, XOR) → IP⁻¹", "#64748B", 10))
        layout.addWidget(info_card)

    def get_password(self): return self.pw_input.text()


class AESPanel(QWidget):
    def __init__(self):
        super().__init__()
        self.setStyleSheet("background:transparent;")
        layout = QHBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(12)

        left = QVBoxLayout()
        left.addWidget(make_label("المفتاح (16 حرفاً لـ AES-128):", "#0F172A", 11, True))
        self.pw_input = make_line_edit("أدخل 16 حرفاً...", "MYSECRETKEY12345")
        left.addWidget(self.pw_input)

        info_card = make_card_frame("#F8FAFC", "#CBD5E1", 8)
        il = QVBoxLayout(info_card)
        il.setContentsMargins(8, 6, 8, 6)
        il.setSpacing(2)
        il.addWidget(make_label("AES-128 Transformations:", "#D97706", 11, True))
        il.addWidget(make_label("1. SubBytes (S-Box non-linear)", "#334155", 10))
        il.addWidget(make_label("2. ShiftRows (Cyclic row shift)", "#334155", 10))
        il.addWidget(make_label("3. MixColumns (Galois Field matrix mult)", "#334155", 10))
        il.addWidget(make_label("4. AddRoundKey (XOR key schedule)", "#334155", 10))
        left.addWidget(info_card)
        layout.addLayout(left, 1)

        state_card = make_card_frame("#F8FAFC", "#CBD5E1", 8)
        sl = QVBoxLayout(state_card)
        sl.setContentsMargins(8, 6, 8, 6)
        sl.addWidget(make_label("مصفوفة الحالة State Matrix (4×4 Bytes)", "#D97706", 11, True, Qt.AlignmentFlag.AlignCenter))

        gw = QWidget()
        gl = QGridLayout(gw)
        gl.setSpacing(3)
        self.state_cells = []
        for r in range(4):
            row_cells = []
            for c in range(4):
                cell = QLabel("00")
                cell.setFixedSize(36, 30)
                cell.setAlignment(Qt.AlignmentFlag.AlignCenter)
                cell.setStyleSheet(grid_cell_style("#FFFFFF", "#D97706", "#0F172A"))
                gl.addWidget(cell, r, c)
                row_cells.append(cell)
            self.state_cells.append(row_cells)
        sl.addWidget(gw)
        layout.addWidget(state_card)

    def get_password(self): return self.pw_input.text()

    def set_state_matrix(self, data_bytes: bytes):
        for r in range(4):
            for c in range(4):
                idx = r + c * 4
                if idx < len(data_bytes):
                    self.state_cells[r][c].setText(f"{data_bytes[idx]:02X}")
                else:
                    self.state_cells[r][c].setText("--")


class HashEncodePanel(QWidget):
    def __init__(self):
        super().__init__()
        self.setStyleSheet("background:transparent;")
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(8)

        row = QHBoxLayout()
        row.addWidget(make_label("اختر دالة التجزئة أو نوع الترميز:", "#0F172A", 11, True))
        self.func_cb = QComboBox()
        self.func_cb.setStyleSheet(
            f"QComboBox{{background:#FFFFFF;color:#0F172A;border:1.5px solid #CBD5E1;"
            f"border-radius:6px;padding:6px 12px;font-size:12px;font-weight:700;}}"
        )
        self.func_cb.addItems([
            "SHA-256", "SHA-512", "MD5", "SHA-1",
            "Base64 Encode", "Base64 Decode", "Hex Encode", "Hex Decode"
        ])
        self.func_cb.currentTextChanged.connect(self._update_info)
        row.addWidget(self.func_cb, 1)
        layout.addLayout(row)

        info_card = make_card_frame("#F8FAFC", "#CBD5E1", 8)
        il = QVBoxLayout(info_card)
        il.setContentsMargins(10, 6, 10, 6)
        self.title_lbl  = make_label("SHA-256 — Secure Hash Algorithm 256-bit", "#059669", 12, True)
        self.desc_lbl   = make_label("دالة تجزئة أمنية باتجاه واحد (One-Way Hash) معتمدة دولياً (NIST Standard)", "#334155", 11)
        il.addWidget(self.title_lbl)
        il.addWidget(self.desc_lbl)
        layout.addWidget(info_card)

        self._update_info("SHA-256")

    def _update_info(self, choice):
        if "SHA-256" in choice:
            self.title_lbl.setText("SHA-256 — Secure Hash Algorithm (256 bits)")
            self.desc_lbl.setText("دالة تجزئة باتجاه واحد ذات مخرجات بحجم 64 حرفاً سداسياً عشرياً (آمنة وموصى بها).")
        elif "SHA-512" in choice:
            self.title_lbl.setText("SHA-512 — High Security Hash Algorithm (512 bits)")
            self.desc_lbl.setText("دالة تجزئة فائقة الأمان مخصصة للمعالجات الحديثة 64-bit (128 Hex Chars).")
        elif "MD5" in choice:
            self.title_lbl.setText("MD5 — Message Digest Algorithm 5 (128 bits)")
            self.desc_lbl.setText("⚠️ غير آمنة سيبرانياً لتصادم البصمات — تُستخدم فقط لالتحقق السريع من سلامة الملفات.")
        elif "Base64" in choice:
            self.title_lbl.setText("Base64 Encoding / Decoding Standard")
            self.desc_lbl.setText("ترميز ثنائي الاتجاه لنقل البيانات والثنائيات عبر بروتوكولات النصوص (ليس تشفيراً).")
        else:
            self.title_lbl.setText("Hexadecimal (Base16) Encoding / Decoding")
            self.desc_lbl.setText("تمثيل البايتات بنظام العد السداسي عشر Hex (كل بايت يُمثَّل بحرفين).")

    def get_choice(self): return self.func_cb.currentText()


class HillPanel(QWidget):
    def __init__(self):
        super().__init__()
        self.setStyleSheet("background:transparent;")
        layout = QHBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(12)

        left = QVBoxLayout()
        left.addWidget(make_label("مفتاح هيل (4 أحرف لـ 2×2):", "#0F172A", 11, True))
        self.key_input = make_line_edit("أدخل 4 أحرف...", "HILL")
        self.key_input.textChanged.connect(self._refresh_matrix)
        left.addWidget(self.key_input)

        self.status_badge = make_badge("فحص الصلاحية", "#D1FAE5", "#059669")
        self.det_lbl = make_label("", "#0284C7", 11, True)
        info_card = make_card_frame("#F8FAFC", "#CBD5E1", 8)
        il = QVBoxLayout(info_card)
        il.setContentsMargins(8, 6, 8, 6)
        il.addWidget(self.status_badge)
        il.addWidget(self.det_lbl)
        left.addWidget(info_card)
        layout.addLayout(left, 1)

        grid_card = make_card_frame("#F8FAFC", "#CBD5E1", 8)
        gl = QVBoxLayout(grid_card)
        gl.setContentsMargins(8, 6, 8, 6)
        gl.addWidget(make_label("مصفوفة المفتاح (2×2 Matrix)", "#0284C7", 11, True, Qt.AlignmentFlag.AlignCenter))

        gw = QWidget()
        gl_grid = QGridLayout(gw)
        gl_grid.setSpacing(3)
        self.matrix_cells = []
        for r in range(2):
            row_cells = []
            for c in range(2):
                cell = QLabel("0")
                cell.setFixedSize(40, 32)
                cell.setAlignment(Qt.AlignmentFlag.AlignCenter)
                cell.setStyleSheet(grid_cell_style("#FFFFFF", "#0284C7", "#0F172A"))
                gl_grid.addWidget(cell, r, c)
                row_cells.append(cell)
            self.matrix_cells.append(row_cells)
        gl.addWidget(gw)
        layout.addWidget(grid_card)
        self._refresh_matrix("HILL")

    def _refresh_matrix(self, text=None):
        key = self.key_input.text().strip()
        try:
            mat, det = hill.parse_key_matrix(key, 2)
            for r in range(2):
                for c in range(2):
                    self.matrix_cells[r][c].setText(str(mat[r][c]))
            inv = hill._mod_inverse(det % 26, 26)
            self.status_badge.setText("✓ مصفوفة صالحة ومستوفية لشرط العكس")
            self.status_badge.setStyleSheet("background:#D1FAE5;color:#059669;border:1px solid #05966944;border-radius:4px;padding:3px 8px;font-weight:700;")
            self.det_lbl.setText(f"det(K) = {det % 26}  |  gcd({det % 26}, 26) = 1  |  det⁻¹ = {inv}")
        except Exception:
            self.status_badge.setText("✗ مصفوفة غير صالحة لفك التشفير")
            self.status_badge.setStyleSheet("background:#FEE2E2;color:#DC2626;border:1px solid #DC262644;border-radius:4px;padding:3px 8px;font-weight:700;")
            self.det_lbl.setText("المحدد غير أولي نسبياً مع 26!")

    def get_key(self): return self.key_input.text()


class VernamPanel(QWidget):
    def __init__(self):
        super().__init__()
        self.setStyleSheet("background:transparent;")
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(8)

        row = QHBoxLayout()
        row.addWidget(make_label("المفتاح التناظري (XOR / OTP Key):", "#0F172A", 11, True))
        self.key_input = make_line_edit("أدخل المفتاح أو اضغط توليد...", "CIPHERKEY")
        row.addWidget(self.key_input, 1)

        self.gen_btn = make_button("🎲 توليد مفتاح OTP عشوائي", "#D97706", "#FFFFFF", 11)
        self.gen_btn.clicked.connect(self._generate_otp)
        row.addWidget(self.gen_btn)
        layout.addLayout(row)

        info_card = make_card_frame("#F8FAFC", "#CBD5E1", 8)
        il = QVBoxLayout(info_card)
        il.setContentsMargins(10, 6, 10, 6)
        il.addWidget(make_label("شفرة فيرنام (Vernam XOR / One-Time Pad Architecture)", "#D97706", 11, True))
        il.addWidget(make_label("• الشفرة الوحيدة غير القابلة للكسر عسكرياً ورياضياً (Perfect Secrecy - Unbreakable) عند استخدام مفتاح عشوائي بنفس طول النص ومرة واحدة فقط.", "#334155", 10))
        self.tracker_lbl = QLabel("متتبع البايتات البتية (Bitwise XOR): Data[i] ⊕ Key[i] → Cipher Hex")
        self.tracker_lbl.setStyleSheet(f"color:#64748B;font-family:{FONT_MONO};")
        il.addWidget(self.tracker_lbl)
        layout.addWidget(info_card)

    def _generate_otp(self):
        import random, string
        k = ''.join(random.choices(string.ascii_uppercase + string.digits, k=16))
        self.key_input.setText(k)

    def get_key(self): return self.key_input.text()


class FrequencyEntropyPanel(QWidget):
    def __init__(self):
        super().__init__()
        self.setStyleSheet("background:transparent;")
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(8)

        info_card = make_card_frame("#F8FAFC", "#CBD5E1", 8)
        il = QVBoxLayout(info_card)
        il.setContentsMargins(10, 6, 10, 6)
        il.setSpacing(4)
        il.addWidget(make_label("📊 محرك تحليل التردد ومقياس عشوائية شانون (Frequency & Shannon Entropy Visualizer)", "#059669", 12, True))
        il.addWidget(make_label("يُمكّنك هذا المحرك من كسر وتتبع الترددات النسبية للحروف الإنجليزية وحساب مقياس الإنتروبي H(X) لقياس سرية التشفير.", "#334155", 11))
        layout.addWidget(info_card)

        stats_row = QHBoxLayout()
        self.entropy_lbl = make_label("مقياس الإنتروبي H(X): — (Bit/Char)", "#0284C7", 12, True)
        self.length_lbl = make_label("إجمالي الحروف: —", "#334155", 11)
        stats_row.addWidget(self.entropy_lbl)
        stats_row.addStretch()
        stats_row.addWidget(self.length_lbl)
        layout.addLayout(stats_row)

        self.freq_chart_lbl = QLabel("اضغط زر (تنفيذ العملية) لحساب الإنتروبي ورسم توزيع أعلى 10 حروف تكراراً...")
        self.freq_chart_lbl.setStyleSheet(f"color:#334155;font-family:{FONT_MONO};font-size:11px;background:#F8FAFC;border:1px solid #CBD5E1;border-radius:6px;padding:8px;")
        layout.addWidget(self.freq_chart_lbl)

    def analyze(self, text: str):
        import collections
        clean = [c.upper() for c in text if c.isalpha()]
        total = len(clean)
        if total == 0:
            self.entropy_lbl.setText("مقياس الإنتروبي H(X): 0.000 Bit/Char")
            self.length_lbl.setText("إجمالي الحروف: 0")
            self.freq_chart_lbl.setText("لا توجد أحرف هجائية للتحليل.")
            return

        counts = collections.Counter(clean)
        entropy = -sum((cnt / total) * math.log2(cnt / total) for cnt in counts.values())

        self.entropy_lbl.setText(f"مقياس الإنتروبي H(X): {entropy:.4f} Bit/Char  (الحد الأقصى النظري: 4.700)")
        self.length_lbl.setText(f"إجمالي الحروف: {total}")

        most_common = counts.most_common(10)
        lines = ["توزيع الترددات النسبية لأكثر الحروف تكراراً:"]
        for char, cnt in most_common:
            pct = (cnt / total) * 100
            bar = "█" * int(pct / 2)
            lines.append(f"  الحرف '{char}': {cnt:3d} مرات ({pct:5.1f}%)  {bar}")

        self.freq_chart_lbl.setText("\n".join(lines))


class NumberTheoryPanel(QWidget):
    def __init__(self):
        super().__init__()
        self.setStyleSheet("background:transparent;")
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(6)

        tabs = QTabWidget()
        tabs.setStyleSheet(
            f"QTabWidget::pane{{border:1px solid #CBD5E1;background:#F8FAFC;border-radius:6px;}}"
            f"QTabBar::tab{{background:#FFFFFF;color:#334155;padding:6px 14px;border:1px solid #CBD5E1;"
            f"border-radius:4px 4px 0 0;font-size:11px;font-weight:700;}}"
            f"QTabBar::tab:selected{{color:#059669;background:#F8FAFC;border-top:2px solid #059669;}}"
        )

        t1 = QWidget()
        l1 = QVBoxLayout(t1)
        r1 = QHBoxLayout()
        r1.addWidget(make_label("n =", "#059669", 11, True))
        self.prime_input = make_line_edit("العدد n...", "97")
        r1.addWidget(self.prime_input, 1)
        self.prime_btn = make_button("فحص الأولية (√n)", "#059669", "#FFFFFF", 11)
        r1.addWidget(self.prime_btn)
        l1.addLayout(r1)

        r2 = QHBoxLayout()
        r2.addWidget(make_label("غربال حتى:", "#64748B", 11))
        self.sieve_input = make_line_edit("الحد الأعلى...", "100")
        r2.addWidget(self.sieve_input, 1)
        self.sieve_btn = make_button("توليد الغربال", "#0284C7", "#FFFFFF", 11)
        r2.addWidget(self.sieve_btn)
        l1.addLayout(r2)
        tabs.addTab(t1, "فحص الأعداد الأولية")

        t2 = QWidget()
        l2 = QVBoxLayout(t2)
        r3 = QHBoxLayout()
        r3.addWidget(make_label("a =", "#059669", 11, True))
        self.gcd_a = make_line_edit("a...", "48")
        r3.addWidget(self.gcd_a, 1)
        r3.addWidget(make_label("b =", "#059669", 11, True))
        self.gcd_b = make_line_edit("b...", "18")
        r3.addWidget(self.gcd_b, 1)
        self.gcd_btn = make_button("حساب GCD / LCM (إقليدس)", "#059669", "#FFFFFF", 11)
        r3.addWidget(self.gcd_btn)
        l2.addLayout(r3)
        tabs.addTab(t2, "GCD & LCM Calculator")

        t3 = QWidget()
        l3 = QVBoxLayout(t3)
        r4 = QHBoxLayout()
        r4.addWidget(make_label("a =", "#059669", 11, True))
        self.inv_a = make_line_edit("a...", "7")
        r4.addWidget(self.inv_a, 1)
        r4.addWidget(make_label("m =", "#059669", 11, True))
        self.inv_m = make_line_edit("m...", "26")
        r4.addWidget(self.inv_m, 1)
        self.inv_btn = make_button("حساب a⁻¹ mod m (3 طرق)", "#059669", "#FFFFFF", 11)
        r4.addWidget(self.inv_btn)
        l3.addLayout(r4)
        tabs.addTab(t3, "المعكوس الضربي Mod Inverse")

        t4 = QWidget()
        l4 = QVBoxLayout(t4)
        r5 = QHBoxLayout()
        r5.addWidget(make_label("p =", "#059669", 11, True))
        self.rsa_p = make_line_edit("أولي 1", "")
        r5.addWidget(self.rsa_p, 1)
        r5.addWidget(make_label("q =", "#059669", 11, True))
        self.rsa_q = make_line_edit("أولي 2", "")
        r5.addWidget(self.rsa_q, 1)
        self.rsa_btn = make_button("توليد مفاتيح RSA", "#059669", "#FFFFFF", 11)
        self.rsa_rand = make_button("توليد عشوائي", "#D97706", "#FFFFFF", 11)
        r5.addWidget(self.rsa_btn)
        r5.addWidget(self.rsa_rand)
        l4.addLayout(r5)
        tabs.addTab(t4, "RSA Primer Key Lab")

        layout.addWidget(tabs)

    def get_prime_n(self):
        try: return int(self.prime_input.text())
        except Exception: return None
    def get_sieve_limit(self):
        try: return int(self.sieve_input.text())
        except Exception: return None
    def get_gcd_vals(self):
        try: return int(self.gcd_a.text()), int(self.gcd_b.text())
        except Exception: return None, None
    def get_inv_vals(self):
        try: return int(self.inv_a.text()), int(self.inv_m.text())
        except Exception: return None, None
    def get_rsa_vals(self):
        try:
            p = int(self.rsa_p.text()) if self.rsa_p.text().strip() else None
            q = int(self.rsa_q.text()) if self.rsa_q.text().strip() else None
            return p, q
        except Exception: return None, None


# ═══════════════════════════════════════════════════════════════════════════
# ⑤ الشريط الجانبي للتنقل (Sidebar & Mode Switch)
# ═══════════════════════════════════════════════════════════════════════════

class SidebarButton(QPushButton):
    def __init__(self, ar_name, code, color="#0284C7"):
        super().__init__()
        self.code = code
        self.active = False
        self._color = color
        self.setText(ar_name)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self._set_inactive()

    def set_theme_colors(self, active_bg, active_fg, inactive_fg, hover_bg):
        self._active_bg = active_bg
        self._active_fg = active_fg
        self._inactive_fg = inactive_fg
        self._hover_bg = hover_bg
        if self.active: self._set_active()
        else: self._set_inactive()

    def _set_active(self):
        self.active = True
        c = self._color
        bg = getattr(self, '_active_bg', f"{c}25")
        fg = getattr(self, '_active_fg', c)
        self.setStyleSheet(
            f"QPushButton{{background:{bg};color:{fg};border:none;"
            f"border-left:4px solid {c};border-radius:0 6px 6px 0;"
            f"padding:9px 14px;text-align:left;font-size:13px;font-weight:700;}}"
        )

    def _set_inactive(self):
        self.active = False
        fg = getattr(self, '_inactive_fg', "#CBD5E1")
        hbg = getattr(self, '_hover_bg', "#1E293B")
        self.setStyleSheet(
            f"QPushButton{{background:transparent;color:{fg};border:none;"
            f"border-left:4px solid transparent;border-radius:0 6px 6px 0;"
            f"padding:9px 14px;text-align:left;font-size:13px;font-weight:400;}}"
            f"QPushButton:hover{{background:{hbg};}}"
        )

    def set_active(self, is_active):
        if is_active: self._set_active()
        else: self._set_inactive()


class Sidebar(QWidget):
    def __init__(self, on_select_cb):
        super().__init__()
        self.setFixedWidth(240)
        self.on_select = on_select_cb
        self.buttons = {}
        self.active_code = None
        self.group_labels = []

        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 12, 0, 12)
        layout.setSpacing(0)

        self.logo = QLabel("◈ CIPHER SPHERE")
        self.logo.setStyleSheet(
            "font-size:16px;font-weight:900;padding:0 16px 12px 16px;background:transparent;letter-spacing:1px;"
        )
        layout.addWidget(self.logo)
        
        self.sep1 = separator("#1E293B")
        layout.addWidget(self.sep1)

        mode_frame = QWidget()
        mode_frame.setStyleSheet("background:transparent;")
        mode_layout = QHBoxLayout(mode_frame)
        mode_layout.setContentsMargins(8, 8, 8, 8)
        mode_layout.setSpacing(6)
        
        self.enc_btn = QPushButton("🔒 تشفير (Encrypt)")
        self.dec_btn = QPushButton("🔓 فك تشفير (Decrypt)")
        for btn in [self.enc_btn, self.dec_btn]:
            btn.setCursor(Qt.CursorShape.PointingHandCursor)
            mode_layout.addWidget(btn)
        
        self._set_mode(True)
        self.enc_btn.clicked.connect(lambda: self._set_mode(True))
        self.dec_btn.clicked.connect(lambda: self._set_mode(False))
        layout.addWidget(mode_frame)
        
        self.sep2 = separator("#1E293B")
        layout.addWidget(self.sep2)

        scroll = QScrollArea()
        scroll.setWidgetResizable(True)
        scroll.setStyleSheet("QScrollArea{background:transparent;border:none;}")
        
        list_widget = QWidget()
        list_widget.setStyleSheet("background:transparent;")
        list_layout = QVBoxLayout(list_widget)
        list_layout.setContentsMargins(0, 4, 0, 4)
        list_layout.setSpacing(2)

        for group_name, _, items in CIPHER_GROUPS:
            grp_lbl = QLabel(group_name)
            grp_lbl.setStyleSheet("font-size:10px;font-weight:800;letter-spacing:1px;padding:10px 16px 4px 16px;background:transparent;")
            list_layout.addWidget(grp_lbl)
            self.group_labels.append(grp_lbl)

            for ar_name, code, en_name, color in items:
                btn = SidebarButton(f"  {ar_name}", code, color)
                btn.setToolTip(en_name)
                btn.clicked.connect(lambda checked, c=code: self._select(c))
                list_layout.addWidget(btn)
                self.buttons[code] = btn

        list_layout.addStretch()
        scroll.setWidget(list_widget)
        layout.addWidget(scroll, 1)
        
        self.sep3 = separator("#1E293B")
        layout.addWidget(self.sep3)

        self.run_btn = make_button("▶  تنفيذ العملية", "#059669", "#FFFFFF", 13, True)
        self.run_btn.setFixedHeight(42)
        self.clr_btn = make_button("✕  مسح الحقول", "#DC2626", "#FFFFFF", 12, False)
        self.clr_btn.setFixedHeight(36)
        
        for w in [self.run_btn, self.clr_btn]:
            wrap = QWidget()
            wrap.setStyleSheet("background:transparent;")
            wl = QVBoxLayout(wrap)
            wl.setContentsMargins(10, 4, 10, 0)
            wl.addWidget(w)
            layout.addWidget(wrap)

        self.is_encrypt = True
        self.active_code = None

    def _select(self, code):
        if self.active_code and self.active_code in self.buttons:
            self.buttons[self.active_code].set_active(False)
        self.active_code = code
        if code in self.buttons:
            self.buttons[code].set_active(True)
        self.on_select(code)

    def _set_mode(self, is_enc: bool):
        self.is_encrypt = is_enc
        active_s = "background:#0284C7;color:#FFFFFF;border:none;border-radius:6px;padding:6px 10px;font-size:11px;font-weight:700;"
        inactive_s = "background:#CBD5E1;color:#475569;border:none;border-radius:6px;padding:6px 10px;font-size:11px;"
        if hasattr(self, '_theme_is_dark') and self._theme_is_dark:
            inactive_s = "background:#1E293B;color:#94A3B8;border:none;border-radius:6px;padding:6px 10px;font-size:11px;"
        self.enc_btn.setStyleSheet(active_s if is_enc else inactive_s)
        self.dec_btn.setStyleSheet(inactive_s if is_enc else active_s)


# ═══════════════════════════════════════════════════════════════════════════
# ⑥ وحدة الإدخال والإخراج والسجل الرياضي (IOConsole)
# ═══════════════════════════════════════════════════════════════════════════

class IOConsole(QWidget):
    def __init__(self):
        super().__init__()
        self.setStyleSheet("background:transparent;")
        layout = QHBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.setSpacing(12)

        self.in_card = make_card_frame("#FFFFFF", "#CBD5E1", 10)
        in_layout = QVBoxLayout(self.in_card)
        in_layout.setContentsMargins(12, 10, 12, 10)
        in_layout.setSpacing(6)
        
        in_header = QHBoxLayout()
        self.in_title = make_label("📥  النص المدخل (Input Text)", "#0284C7", 12, True)
        in_header.addWidget(self.in_title)
        in_layout.addLayout(in_header)

        self.in_editor = QTextEdit()
        self.in_editor.setPlaceholderText("أدخل النص المراد تشفيره أو فك تشفيره هنا...")
        in_layout.addWidget(self.in_editor)
        layout.addWidget(self.in_card, 1)

        self.out_card = make_card_frame("#FFFFFF", "#CBD5E1", 10)
        out_layout = QVBoxLayout(self.out_card)
        out_layout.setContentsMargins(12, 10, 12, 10)
        out_layout.setSpacing(6)

        out_header = QHBoxLayout()
        self.out_title = make_label("📤  النتيجة (Output Result)", "#059669", 12, True)
        out_header.addWidget(self.out_title)
        
        self.copy_btn = QPushButton("نسخ")
        self.copy_btn.setFixedSize(50, 24)
        self.copy_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        
        self.transfer_btn = QPushButton("← نقل للإدخال")
        self.transfer_btn.setFixedSize(95, 24)
        self.transfer_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        
        out_header.addStretch()
        out_header.addWidget(self.copy_btn)
        out_header.addWidget(self.transfer_btn)
        out_layout.addLayout(out_header)

        self.out_editor = QTextEdit()
        self.out_editor.setReadOnly(True)
        self.out_editor.setPlaceholderText("ستظهر النتيجة المباشرة هنا...")
        out_layout.addWidget(self.out_editor)
        self.copy_btn.clicked.connect(lambda: QApplication.clipboard().setText(self.out_editor.toPlainText()))
        layout.addWidget(self.out_card, 1)

        self.steps_card = make_card_frame("#FFFFFF", "#CBD5E1", 10)
        steps_layout = QVBoxLayout(self.steps_card)
        steps_layout.setContentsMargins(12, 10, 12, 10)
        steps_layout.setSpacing(6)

        steps_header = QHBoxLayout()
        self.steps_title = make_label("🔬 السجل الرياضي التفصيلي (Steps Console)", "#7C3AED", 12, True)
        steps_header.addWidget(self.steps_title)
        
        self.clr_steps = QPushButton("مسح السجل")
        self.clr_steps.setFixedSize(70, 24)
        self.clr_steps.setCursor(Qt.CursorShape.PointingHandCursor)
        steps_header.addStretch()
        steps_header.addWidget(self.clr_steps)
        steps_layout.addLayout(steps_header)

        self.steps_console = QTextEdit()
        self.steps_console.setReadOnly(True)
        self.steps_console.setPlaceholderText("تفاصيل الخطوات والحسابات الرياضية والمصفوفات ستظهر هنا...")
        steps_layout.addWidget(self.steps_console)
        self.clr_steps.clicked.connect(self.steps_console.clear)
        layout.addWidget(self.steps_card, 1)

    def get_input(self): return self.in_editor.toPlainText()
    def set_output(self, text): self.out_editor.setPlainText(text)
    def get_output(self): return self.out_editor.toPlainText()
    def append_steps(self, text): self.steps_console.append(text + "\n")
    def clear_all(self):
        self.in_editor.clear()
        self.out_editor.clear()
        self.steps_console.clear()


# ═══════════════════════════════════════════════════════════════════════════
# ⑦ النافذة الرئيسية (Main Application Window with Theme Switcher)
# ═══════════════════════════════════════════════════════════════════════════

class CipherSphereApp(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("CipherSphere — معمل التشفير والأمان السيبراني")
        self.resize(1440, 920)
        self.setMinimumSize(1100, 720)
        
        self.current_theme = THEMES["dark"]
        self._build_ui()
        self._apply_current_theme()

    def _build_ui(self):
        self.root = QWidget()
        self.setCentralWidget(self.root)
        
        root_layout = QVBoxLayout(self.root)
        root_layout.setContentsMargins(0, 0, 0, 0)
        root_layout.setSpacing(0)

        root_layout.addWidget(self._build_header())

        self.body = QWidget()
        body_layout = QHBoxLayout(self.body)
        body_layout.setContentsMargins(0, 0, 0, 0)
        body_layout.setSpacing(0)

        self.sidebar = Sidebar(self._on_cipher_select)
        self.sidebar.run_btn.clicked.connect(self._execute)
        self.sidebar.clr_btn.clicked.connect(self._clear_all)
        body_layout.addWidget(self.sidebar)

        self.main_content = QWidget()
        main_layout = QVBoxLayout(self.main_content)
        main_layout.setContentsMargins(16, 12, 16, 12)
        main_layout.setSpacing(12)

        self.config_container = make_card_frame("#FFFFFF", "#CBD5E1", 12)
        self.config_container.setMinimumHeight(210)
        config_main_layout = QVBoxLayout(self.config_container)
        config_main_layout.setContentsMargins(16, 12, 16, 12)
        config_main_layout.setSpacing(8)

        panel_header = QHBoxLayout()
        self.panel_title = make_label("▸ Caesar Cipher — شفرة قيصر", "#0284C7", 15, True)
        self.panel_desc  = make_label("شفرة الإزاحة الكلاسيكية", "#64748B", 11)
        panel_header.addWidget(self.panel_title)
        panel_header.addStretch()
        panel_header.addWidget(self.panel_desc)
        config_main_layout.addLayout(panel_header)
        
        self.panel_sep = separator("#CBD5E1")
        config_main_layout.addWidget(self.panel_sep)

        self.panel_stack = QStackedWidget()
        self.panel_stack.setStyleSheet("background:transparent;border:none;")

        self.panels = {}
        self._init_panels()
        for code, widget in self.panels.items():
            self.panel_stack.addWidget(widget)

        config_main_layout.addWidget(self.panel_stack, 1)
        main_layout.addWidget(self.config_container)

        self.io_console = IOConsole()
        self.io_console.transfer_btn.clicked.connect(
            lambda: self.io_console.in_editor.setPlainText(self.io_console.get_output())
        )
        main_layout.addWidget(self.io_console, 1)

        body_layout.addWidget(self.main_content, 1)
        root_layout.addWidget(self.body, 1)

        self.sidebar._select("caesar")

    def _build_header(self):
        self.header = QWidget()
        self.header.setFixedHeight(64)
        layout = QHBoxLayout(self.header)
        layout.setContentsMargins(20, 0, 20, 0)

        brand = QVBoxLayout()
        self.header_title = QLabel("◈  CIPHER SPHERE")
        self.header_title.setStyleSheet("font-size:20px;font-weight:900;letter-spacing:2px;background:transparent;")
        self.header_sub = QLabel("مختبر التشفير الأكاديمي المتقدم  ·  Applied Cryptography Suite")
        self.header_sub.setStyleSheet("font-size:11px;background:transparent;")
        brand.addWidget(self.header_title)
        brand.addWidget(self.header_sub)
        layout.addLayout(brand)
        layout.addStretch()

        self.credits_lbl = QLabel(
            "إعداد: محمد غالب العصيمي  |  عرفات الكاملي\n"
            "إشراف الأستاذة: سبأ زمام  ·  تقنية المعلومات & الأمن السيبراني"
        )
        self.credits_lbl.setAlignment(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter)
        self.credits_lbl.setStyleSheet("font-size:11px;background:transparent;")
        layout.addWidget(self.credits_lbl)

        # زر محول الأنماط (Theme Switcher Button)
        self.theme_btn = QPushButton("☀️  النمط الأبيض (Light Mode)")
        self.theme_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.theme_btn.clicked.connect(self.toggle_theme)
        layout.addWidget(self.theme_btn)

        self.status_lbl = QLabel("● SECURE / ACTIVE")
        layout.addWidget(self.status_lbl)
        return self.header

    def toggle_theme(self):
        """التبديل التفاعلي بين النمط الليلي السيبراني والنمط الأبيض النهاري"""
        if self.current_theme["name"] == "dark":
            self.current_theme = THEMES["light"]
        else:
            self.current_theme = THEMES["dark"]
        self._apply_current_theme()

    def _apply_current_theme(self):
        t = self.current_theme
        is_dark = (t["name"] == "dark")
        self.sidebar._theme_is_dark = is_dark

        self.setStyleSheet(
            f"QMainWindow{{background:{t['bg']};}}"
            f"QWidget{{font-family:{FONT_SANS};color:{t['text_main']};}}"
            f"QToolTip{{background:{t['card_bg']};color:{t['text_main']};border:1px solid {t['card_border']};padding:4px 8px;font-size:12px;}}"
        )

        self.root.setStyleSheet(f"background:{t['bg']};")
        self.body.setStyleSheet(f"background:{t['bg']};")
        self.main_content.setStyleSheet(f"background:{t['bg']};")

        # Header Theme
        self.header.setStyleSheet(f"background:{t['panel_bg']};border-bottom:1px solid {t['border']};")
        self.header_title.setStyleSheet(f"color:{t['cyan']};font-size:20px;font-weight:900;letter-spacing:2px;background:transparent;")
        self.header_sub.setStyleSheet(f"color:{t['text_muted']};font-size:11px;background:transparent;")
        self.credits_lbl.setStyleSheet(f"color:{t['text_sub']};font-size:11px;background:transparent;")
        self.theme_btn.setText(t["btn_theme_txt"])
        self.theme_btn.setStyleSheet(
            f"background:{t['cyan']};color:#FFFFFF;border:none;border-radius:6px;"
            f"padding:6px 14px;font-size:12px;font-weight:700;"
        )
        self.status_lbl.setStyleSheet(
            f"color:{t['status_fg']};background:{t['status_bg']};border:1px solid {t['status_fg']};"
            f"border-radius:6px;padding:5px 14px;font-weight:700;font-size:12px;"
        )

        # Sidebar Theme
        self.sidebar.setStyleSheet(f"background:{t['panel_bg']};border-right:1px solid {t['border']};")
        self.sidebar.logo.setStyleSheet(f"color:{t['cyan']};font-size:16px;font-weight:900;padding:0 16px 12px 16px;background:transparent;letter-spacing:1px;")
        
        self.sidebar.sep1.setStyleSheet(f"color:{t['border']};background:{t['border']};border:none;max-height:1px;")
        self.sidebar.sep2.setStyleSheet(f"color:{t['border']};background:{t['border']};border:none;max-height:1px;")
        self.sidebar.sep3.setStyleSheet(f"color:{t['border']};background:{t['border']};border:none;max-height:1px;")
        
        self.sidebar._set_mode(self.sidebar.is_encrypt)
        for grp_lbl in self.sidebar.group_labels:
            grp_lbl.setStyleSheet(f"color:{t['text_muted']};font-size:10px;font-weight:800;letter-spacing:1px;padding:10px 16px 4px 16px;background:transparent;")
        
        for btn in self.sidebar.buttons.values():
            btn.set_theme_colors(
                active_bg=f"{t['cyan']}25",
                active_fg=t['cyan'],
                inactive_fg=t['text_sub'],
                hover_bg=t['card_bg_alt']
            )

        # Config Container Theme
        self.config_container.setStyleSheet(f"QFrame{{background:{t['card_bg']};border:1px solid {t['card_border']};border-radius:12px;}}")
        self.panel_title.setStyleSheet(f"color:{t['cyan']};font-size:15px;font-weight:700;background:transparent;")
        self.panel_desc.setStyleSheet(f"color:{t['text_muted']};font-size:11px;background:transparent;")
        self.panel_sep.setStyleSheet(f"color:{t['card_border']};background:{t['card_border']};border:none;max-height:1px;")

        # IO Console Theme
        self.io_console.in_card.setStyleSheet(f"QFrame{{background:{t['card_bg']};border:1px solid {t['card_border']};border-radius:10px;}}")
        self.io_console.out_card.setStyleSheet(f"QFrame{{background:{t['card_bg']};border:1px solid {t['card_border']};border-radius:10px;}}")
        self.io_console.steps_card.setStyleSheet(f"QFrame{{background:{t['card_bg']};border:1px solid {t['card_border']};border-radius:10px;}}")

        self.io_console.in_title.setStyleSheet(f"color:{t['cyan']};font-size:12px;font-weight:700;background:transparent;")
        self.io_console.out_title.setStyleSheet(f"color:{t['green']};font-size:12px;font-weight:700;background:transparent;")
        self.io_console.steps_title.setStyleSheet(f"color:{t['purple']};font-size:12px;font-weight:700;background:transparent;")

        btn_style = f"background:{t['card_bg_alt']};color:{t['text_main']};border:1px solid {t['card_border']};border-radius:4px;font-size:11px;font-weight:700;"
        self.io_console.copy_btn.setStyleSheet(btn_style)
        self.io_console.transfer_btn.setStyleSheet(btn_style)
        self.io_console.clr_steps.setStyleSheet(btn_style)

        edit_style = f"QTextEdit{{background:{t['input_bg']};color:{t['text_main']};border:1.5px solid {t['input_border']};border-radius:6px;font-family:{FONT_MONO};font-size:13px;padding:8px;}}"
        self.io_console.in_editor.setStyleSheet(edit_style)
        self.io_console.out_editor.setStyleSheet(edit_style)
        
        steps_edit_style = f"QTextEdit{{background:{t['steps_bg']};color:{t['steps_text']};border:1.5px solid {t['card_border']};border-radius:6px;font-family:{FONT_MONO};font-size:12px;padding:8px;}}"
        self.io_console.steps_console.setStyleSheet(steps_edit_style)

    def _init_panels(self):
        self.caesar_panel     = CaesarPanel()
        self.multi_panel      = MultiplicativePanel()
        self.affine_panel     = AffinePanel()
        self.hill_panel       = HillPanel()
        self.vigenere_panel   = VigenerePanel("الكلمة المفتاحية (Vigenère Key)")
        self.autokey_panel    = AutoKeyPanel()
        self.runkey_panel     = RunningKeyPanel()
        self.playfair_panel   = PlayfairPanel()
        self.railfence_panel  = RailFencePanel()
        self.keyedperm_panel  = KeyedPermutationPanel()
        self.combined_panel   = CombinedPanel()
        self.des_panel        = DESPanel()
        self.aes_panel        = AESPanel()
        self.vernam_panel     = VernamPanel()
        self.hashencode_panel = HashEncodePanel()
        self.freqentropy_panel = FrequencyEntropyPanel()
        self.numtheory_panel  = NumberTheoryPanel()

        self.caesar_panel.bf_btn.clicked.connect(self._brute_force_caesar)

        self.numtheory_panel.prime_btn.clicked.connect(self._nt_prime_check)
        self.numtheory_panel.sieve_btn.clicked.connect(self._nt_sieve)
        self.numtheory_panel.gcd_btn.clicked.connect(self._nt_gcd)
        self.numtheory_panel.inv_btn.clicked.connect(self._nt_mod_inv)
        self.numtheory_panel.rsa_btn.clicked.connect(self._nt_rsa)
        self.numtheory_panel.rsa_rand.clicked.connect(self._nt_rsa_random)

        mapping = {
            "caesar":         self.caesar_panel,
            "multiplicative": self.multi_panel,
            "affine":         self.affine_panel,
            "hill":           self.hill_panel,
            "vigenere":       self.vigenere_panel,
            "autokey":        self.autokey_panel,
            "running_key":    self.runkey_panel,
            "playfair":       self.playfair_panel,
            "rail_fence":     self.railfence_panel,
            "keyed_perm":     self.keyedperm_panel,
            "combined":       self.combined_panel,
            "des":            self.des_panel,
            "aes":            self.aes_panel,
            "vernam":         self.vernam_panel,
            "hash_encode":    self.hashencode_panel,
            "freq_entropy":   self.freqentropy_panel,
            "num_theory":     self.numtheory_panel,
        }
        self.panels = mapping

    _PANEL_META = {
        "caesar":        ("شفرة قيصر — Caesar Cipher",           "شفرة الإزاحة الكلاسيكية مع المسطرة التفاعلية"),
        "multiplicative": ("شفرة الضرب — Multiplicative Cipher",  "C(x) = a·x mod 26  |  gcd(a, 26) = 1"),
        "affine":        ("شفرة أفاين — Affine Cipher",           "C(x) = (a·x + b) mod 26"),
        "hill":          ("شفرة هيل — Hill Cipher 2×2 Matrix",   "C = K × P (mod 26)  |  det(K)⁻¹ mod 26"),
        "vigenere":      ("شفرة فيجينير — Vigenère Cipher",        "Polyalphabetic — C_i = (P_i + K_i) mod 26"),
        "autokey":       ("مفتاح تلقائي — Auto-Key Cipher",          "تمديد المفتاح باستخدام أحرف النص الأصلي"),
        "running_key":   ("مفتاح جاري — Running Key Cipher",      "نص طويل كمفتاح — بدون تكرار دوري"),
        "playfair":      ("شفرة بلاي فير — Playfair Cipher",       "Digram Substitution 5×5 Matrix | I=J"),
        "rail_fence":    ("سياج السكة — Rail Fence Cipher",         "Zig-Zag Transposition Path"),
        "keyed_perm":    ("تبديل بمفتاح — Keyed Permutation",        "Columnar Permutation with Keyword"),
        "combined":      ("المدمج — Rail Fence + Keyed Permutation", "Rail Fence ⊕ Keyed Permutation Pipeline"),
        "des":           ("DES — Data Encryption Standard",             "64-bit Block / Feistel / CBC Mode"),
        "aes":           ("AES-128 — Advanced Encryption Standard",     "128-bit / 4×4 State Matrix / 10 Rounds"),
        "vernam":        ("شفرة فيرنام — Vernam XOR / One-Time Pad",     "XOR Bitwise Encryption  |  Perfect Secrecy"),
        "hash_encode":   ("الهاش والترميز — Hashing & Encoding",       "SHA-256 · SHA-512 · MD5 · Base64 · Hex"),
        "freq_entropy":  ("تحليل التردد والإنتروبي — Cryptanalysis",    "Shannon Entropy H(X)  |  Letter Frequency Visualizer"),
        "num_theory":    ("معمل نظرية الأعداد — Number Theory Lab",    "GCD · LCM · إقليدس · المعكوس الضربي · تمهيد RSA"),
    }

    def _on_cipher_select(self, code: str):
        self.current_code = code
        meta = self._PANEL_META.get(code, (code, ""))
        self.panel_title.setText(f"▸  {meta[0]}")
        self.panel_desc.setText(meta[1])

        idx = list(self.panels.keys()).index(code)
        self.panel_stack.setCurrentIndex(idx)

        is_lab = (code == "num_theory")
        self.sidebar.run_btn.setVisible(not is_lab)

    def _execute(self):
        code = getattr(self, 'current_code', 'caesar')
        text = self.io_console.get_input().strip()
        is_enc = self.sidebar.is_encrypt

        if not text:
            QMessageBox.warning(self, "تنبيه", "يرجى إدخال نص في صندوق الإدخال.")
            return

        try:
            result, steps = self._run_cipher(code, text, is_enc)
            self.io_console.set_output(result)
            self.io_console.append_steps(steps)

            if code == "aes" and is_enc:
                try:
                    raw = base64.b64decode(result.strip())
                    self.aes_panel.set_state_matrix(raw[16:32])
                except Exception:
                    pass

            if code == "combined":
                rails = self.combined_panel.get_rails()
                key   = self.combined_panel.get_key()
                if is_enc:
                    inter, _ = combined_transposition.encrypt(text, rails, key)
                else:
                    inter, _ = combined_transposition.decrypt(text, rails, key)
                self.combined_panel.set_intermediate(inter)

            if code == "vigenere":
                self.vigenere_panel.update_tracker(text, self.vigenere_panel.get_key())
            elif code == "autokey":
                self.autokey_panel.update_tracker(text, is_dec=not is_enc)
            elif code == "running_key":
                alpha_len = len([c for c in text if c.isalpha()])
                self.runkey_panel.update_len(alpha_len)

        except Exception as ex:
            QMessageBox.critical(self, "خطأ في المعالجة", str(ex))

    def _run_cipher(self, code: str, text: str, is_enc: bool) -> tuple[str, str]:
        steps = ""

        if code == "caesar":
            k = self.caesar_panel.get_shift()
            result = caesar.encrypt(text, k) if is_enc else caesar.decrypt(text, k)
            steps = (
                f"{'═'*55}\n  شفرة قيصر — {'تشفير' if is_enc else 'فك تشفير'}\n{'═'*55}\n"
                f"  الإزاحة k = {k}\n"
                f"  {'C(x) = (x + ' + str(k) + ') mod 26' if is_enc else 'P(x) = (x - ' + str(k) + ') mod 26'}\n"
                f"  النص المدخل: {text[:60]}\n  النتيجة:     {result[:60]}\n"
            )

        elif code == "multiplicative":
            a = self.multi_panel.get_a()
            result = multiplicative.encrypt(text, a) if is_enc else multiplicative.decrypt(text, a)
            steps = multiplicative.get_steps(text, a, not is_enc)

        elif code == "affine":
            a = self.affine_panel.get_a()
            b = self.affine_panel.get_b()
            result = affine.encrypt(text, a, b) if is_enc else affine.decrypt(text, a, b)
            steps = affine.get_steps(text, a, b, not is_enc)

        elif code == "vigenere":
            k = self.vigenere_panel.get_key()
            result = vigenere.encrypt(text, k) if is_enc else vigenere.decrypt(text, k)
            steps = (
                f"{'═'*55}\n  شفرة فيجينير — {'تشفير' if is_enc else 'فك تشفير'}\n{'═'*55}\n"
                f"  المفتاح: {k}\n  طول المفتاح: {len(k)} حرفاً\n"
                f"  النتيجة: {result[:60]}\n"
            )

        elif code == "autokey":
            seed = self.autokey_panel.get_seed()
            result = autokey.encrypt(text, seed) if is_enc else autokey.decrypt(text, seed)
            steps = autokey.get_steps(text, seed, not is_enc)

        elif code == "running_key":
            key_text = self.runkey_panel.get_key()
            result = running_key.encrypt(text, key_text) if is_enc else running_key.decrypt(text, key_text)
            steps = running_key.get_steps(text, key_text, not is_enc)

        elif code == "playfair":
            k = self.playfair_panel.get_key()
            result = playfair.transform(text, k, decrypt=not is_enc)
            steps = (
                f"{'═'*55}\n  شفرة Playfair 5×5 — {'تشفير' if is_enc else 'فك تشفير'}\n{'═'*55}\n"
                f"  المفتاح: {k}\n  النتيجة: {result[:60]}\n"
            )

        elif code == "rail_fence":
            r = self.railfence_panel.get_rails()
            result = rail_fence.encrypt(text, r) if is_enc else rail_fence.decrypt(text, r)
            steps = (
                f"{'═'*55}\n  Rail Fence — {'تشفير' if is_enc else 'فك تشفير'}\n{'═'*55}\n"
                f"  عدد السكك: {r}\n  النتيجة: {result[:60]}\n"
            )

        elif code == "keyed_perm":
            k = self.keyedperm_panel.get_key()
            result = keyed_permutation.encrypt(text, k) if is_enc else keyed_permutation.decrypt(text, k)
            steps = keyed_permutation.get_steps(text, k, not is_enc)

        elif code == "combined":
            rails = self.combined_panel.get_rails()
            key   = self.combined_panel.get_key()
            if is_enc:
                inter, final = combined_transposition.encrypt(text, rails, key)
            else:
                inter, final = combined_transposition.decrypt(text, rails, key)
            result = final
            steps = combined_transposition.get_steps(text, rails, key, not is_enc)

        elif code == "des":
            pw = self.des_panel.get_password()
            result = des_cipher.encrypt(text, pw) if is_enc else des_cipher.decrypt(text, pw)
            steps = des_cipher.get_steps(text, pw, not is_enc)

        elif code == "aes":
            pw = self.aes_panel.get_password()
            result = aes_cipher.encrypt(text, pw) if is_enc else aes_cipher.decrypt(text, pw)
            steps = aes_cipher.get_steps(text, pw, not is_enc)

        elif code == "hill":
            k = self.hill_panel.get_key()
            result = hill.encrypt(text, k, 2) if is_enc else hill.decrypt(text, k, 2)
            steps = hill.get_steps(text, k, 2, not is_enc)

        elif code == "vernam":
            k = self.vernam_panel.get_key()
            result = vernam_xor.process(text, k, not is_enc)
            steps = (
                f"{'═'*55}\n  شفرة فيرنام / XOR (One-Time Pad Architecture)\n{'═'*55}\n"
                f"  المفتاح: {k}\n  حجم المفتاح: {len(k)} بايت\n"
                f"  {'تشفير (Plain ⊕ Key → Cipher Hex)' if is_enc else 'فك تشفير (Cipher Hex ⊕ Key → Plain)'}\n"
                f"  النتيجة: {result}\n"
            )

        elif code == "freq_entropy":
            self.freqentropy_panel.analyze(text)
            result = f"تم إجراء التحليل البصري لحجم {len(text)} حرف."
            steps = (
                f"{'═'*55}\n  نتائج تحليل الترددات ومقياس الإنتروبي (Cryptanalysis)\n{'═'*55}\n"
                f"  {self.freqentropy_panel.entropy_lbl.text()}\n"
                f"  {self.freqentropy_panel.length_lbl.text()}\n\n"
                f"  {self.freqentropy_panel.freq_chart_lbl.text()}\n"
            )

        elif code == "hash_encode":
            choice = self.hashencode_panel.get_choice()
            if 'Encode' in choice or 'Decode' in choice:
                result = hashing_encoding.process_encoding(text, choice)
                steps = (
                    f"{'═'*55}\n  معالجة الترميز — {choice}\n{'═'*55}\n"
                    f"  المدخل:  {text[:60]}\n  النتيجة: {result}\n"
                )
            else:
                result = hashing_encoding.calculate_hash(text, choice)
                steps = (
                    f"{'═'*55}\n  حساب البصمة الرقمية (Cryptographic Hash) — {choice}\n{'═'*55}\n"
                    f"  النص المدخل: {text[:60]}\n  البصمة الرقمية: {result}\n"
                )

        else:
            raise ValueError(f"خوارزمية غير معروفة: {code}")

        return result, steps

    def _brute_force_caesar(self):
        text = self.io_console.get_input().strip()
        if not text:
            QMessageBox.warning(self, "تنبيه", "أدخل النص المشفر أولاً.")
            return
        result = caesar.brute_force(text)
        self.io_console.set_output(result)
        self.io_console.append_steps(
            f"{'═'*55}\n  Brute-Force Caesar Attack Analysis\n{'═'*55}\n{result}"
        )

    def _nt_prime_check(self):
        n = self.numtheory_panel.get_prime_n()
        if n is None:
            QMessageBox.warning(self, "تنبيه", "أدخل عدداً صحيحاً صالحاً."); return
        steps = number_theory_lab.is_prime_steps(n)
        is_p  = number_theory_lab.is_prime(n)
        result = f"{n} {'عدد أولي ✓' if is_p else 'ليس عدداً أولياً ✗'}"
        self.io_console.set_output(result)
        self.io_console.append_steps(steps)

    def _nt_sieve(self):
        lim = self.numtheory_panel.get_sieve_limit()
        if lim is None:
            QMessageBox.warning(self, "تنبيه", "أدخل الحد الأعلى للغربلة."); return
        primes = number_theory_lab.generate_primes(lim)
        result = f"الأعداد الأولية حتى {lim} ({len(primes)} عدداً):\n" + ', '.join(map(str, primes))
        steps = (
            f"{'═'*55}\n  غربال أراتوستينيس (Sieve of Eratosthenes)\n{'═'*55}\n"
            f"  الحد الأعلى: {lim}  |  عدد الأعداد الأولية: {len(primes)}\n"
        )
        self.io_console.set_output(result)
        self.io_console.append_steps(steps)

    def _nt_gcd(self):
        a, b = self.numtheory_panel.get_gcd_vals()
        if a is None or b is None:
            QMessageBox.warning(self, "تنبيه", "أدخل قيمتين صحيحتين."); return
        g = number_theory_lab.gcd(a, b)
        l = number_theory_lab.lcm(a, b)
        result = f"gcd({a}, {b}) = {g}\nlcm({a}, {b}) = {l}"
        steps = number_theory_lab.gcd_steps(a, b) + "\n" + number_theory_lab.extended_gcd_steps(a, b)
        self.io_console.set_output(result)
        self.io_console.append_steps(steps)

    def _nt_mod_inv(self):
        a, m = self.numtheory_panel.get_inv_vals()
        if a is None or m is None:
            QMessageBox.warning(self, "تنبيه", "أدخل قيمتين صحيحتين."); return
        steps = number_theory_lab.mod_inverse_steps(a, m)
        try:
            inv = number_theory_lab.mod_inverse_ext(a, m)
            result = f"{a}⁻¹ mod {m} = {inv}\nتحقق: {a} × {inv} mod {m} = {(a*inv)%m}"
        except ValueError as e:
            result = str(e)
        self.io_console.set_output(result)
        self.io_console.append_steps(steps)

    def _nt_rsa(self):
        p, q = self.numtheory_panel.get_rsa_vals()
        try:
            result = number_theory_lab.rsa_math_demo(p, q)
            steps = result
        except Exception as ex:
            result = str(ex)
            steps = f"خطأ: {ex}"
        self.io_console.set_output(result)
        self.io_console.append_steps(steps)

    def _nt_rsa_random(self):
        self.numtheory_panel.rsa_p.setText("")
        self.numtheory_panel.rsa_q.setText("")
        self._nt_rsa()

    def _clear_all(self):
        self.io_console.clear_all()


# ═══════════════════════════════════════════════════════════════════════════
# ⑧ نقطة الإطلاق (Main Entry Point)
# ═══════════════════════════════════════════════════════════════════════════

def main():
    app = QApplication(sys.argv)
    app.setApplicationName("CipherSphere")
    app.setOrganizationName("CipherSphere Academy")

    font = QFont("Segoe UI", 11)
    font.setHintingPreference(QFont.HintingPreference.PreferFullHinting)
    app.setFont(font)

    window = CipherSphereApp()
    window.show()
    sys.exit(app.exec())


if __name__ == "__main__":
    main()
