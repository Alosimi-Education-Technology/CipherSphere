from PyQt5.QtCore import Qt
from PyQt5.QtWidgets import (
    QMainWindow, QWidget, QVBoxLayout, QHBoxLayout, QGridLayout,
    QLabel, QPushButton, QTextEdit, QLineEdit, QComboBox, QSpinBox,
    QTabWidget, QFrame, QSplitter, QMessageBox, QApplication
)
from ciphers import caesar, vigenere, playfair, rail_fence, vernam_xor, monoalphabetic, des_cipher, aes_cipher, hashing_encoding, hill

BG, PANEL, PANEL_2, BORDER = '#0B0F19', '#111827', '#0F172A', '#1E293B'
TEXT, MUTED, CYAN, GREEN, RED = '#F8FAFC', '#94A3B8', '#06B6D4', '#10B981', '#EF4444'

class CipherSphereUI(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle('CipherSphere — منصة التشفير والأمان السيبراني')
        self.resize(1280, 780)
        self.build_ui()

    def build_ui(self):
        root = QWidget()
        self.setCentralWidget(root)
        layout = QVBoxLayout(root)
        layout.setContentsMargins(16, 16, 16, 16)

        header = QFrame()
        header.setStyleSheet("background:" + PANEL + "; border:1px solid " + BORDER + "; border-radius:10px;")
        h_layout = QHBoxLayout(header)
        brand = QVBoxLayout()
        title = QLabel('◈ CIPHER SPHERE — فلك الشفرات والأمان')
        title.setStyleSheet("color:" + CYAN + "; font-size:22px; font-weight:900;")
        sub = QLabel('مختبر التشفير الأكاديمي المتكامل (Applied Cryptography Suite)')
        sub.setStyleSheet("color:" + MUTED + "; font-size:12px;")
        brand.addWidget(title)
        brand.addWidget(sub)
        h_layout.addLayout(brand)
        h_layout.addStretch()

        credits = QLabel('إعداد الطلاب: محمد غالب العصيمي | عرفات الكاملي\nإشراف الأستاذة: سبأ زمام\nقسم تقنية المعلومات & الأمن السيبراني')
        credits.setAlignment(Qt.AlignRight | Qt.AlignVCenter)
        credits.setStyleSheet("color:" + TEXT + "; font-size:12px; font-weight:bold;")
        h_layout.addWidget(credits)

        status = QLabel('● SECURE / ACTIVE')
        status.setStyleSheet("color:" + GREEN + "; background:#052E25; border:1px solid #065F46; border-radius:6px; padding:6px 12px; font-weight:bold;")
        h_layout.addWidget(status)
        layout.addWidget(header)

        self.tabs = QTabWidget()
        self.tabs.setStyleSheet("QTabWidget::pane { border:1px solid " + BORDER + "; background:" + BG + "; border-radius:8px; } QTabBar::tab { background:" + PANEL + "; color:" + MUTED + "; padding:10px 20px; border:1px solid " + BORDER + "; border-radius:6px 6px 0 0; } QTabBar::tab:selected { color:" + TEXT + "; background:" + PANEL_2 + "; border-top:2px solid " + CYAN + "; font-weight:bold; }")

        self.tabs.addTab(self.ciphers_tab(), 'الشفرات الأساسية والحديثة (Ciphers)')
        self.tabs.addTab(self.cracker_tab(), 'الكسر التلقائي (Brute-Force)')
        self.tabs.addTab(self.hash_tab(), 'التجزئة والترميز (Hashing & Encoding)')
        layout.addWidget(self.tabs)

    def ciphers_tab(self):
        page = QWidget()
        layout = QVBoxLayout(page)
        controls = QFrame()
        controls.setStyleSheet("background:" + PANEL + "; border:1px solid " + BORDER + "; border-radius:10px;")
        grid = QGridLayout(controls)

        self.cipher_map = {
            'شفرة قيصر (Caesar Cipher)': 'Caesar',
            'شفرة هيل (Hill Cipher 2x2)': 'Hill',
            'شفرة فيجنير (Vigenère Cipher)': 'Vigenere',
            'شفرة بلايفير (Playfair 5x5)': 'Playfair',
            'شفرة السكة المتعرجة (Rail Fence)': 'RailFence',
            'شفرة فيرنام / إكس أور (Vernam / XOR)': 'Vernam',
            'شفرة الاستبدال الأبجدي (Monoalphabetic Substitution)': 'CipherC',
            'شفرة دي إي إس القياسية (DES - 64-bit)': 'DES',
            'شفرة إي إي إس المعتمدة (AES-256-GCM)': 'AES-256',
            'شفرة إي إي إس القياسية (AES-128-GCM)': 'AES-128',
        }

        self.cipher_cb = QComboBox()
        self.cipher_cb.addItems(list(self.cipher_map.keys()))
        self.cipher_cb.currentTextChanged.connect(self.on_cipher_select)

        self.key_input = QLineEdit('3')
        self.rails_input = QSpinBox()
        self.rails_input.setRange(2, 20)
        self.rails_input.setValue(3)
        self.rails_input.setEnabled(False)

        self.op_cb = QComboBox()
        self.op_cb.addItems(['تشفير (Encrypt)', 'فك التشفير (Decrypt)'])

        exec_btn = QPushButton('⚡ تشغيل الشفرة')
        exec_btn.setStyleSheet("background:" + PANEL + "; color:" + TEXT + "; border:1px solid " + BORDER + "; border-radius:6px; padding:8px 16px; font-weight:bold;")
        exec_btn.clicked.connect(self.run_cipher)

        self.info_lbl = QLabel('الخوارزمية الحالية: شفرة قيصر الكلاسيكية')
        self.info_lbl.setStyleSheet("color:" + CYAN + "; font-weight:bold;")

        grid.addWidget(QLabel('اختر الشفرة:'), 0, 0)
        grid.addWidget(self.cipher_cb, 0, 1)
        grid.addWidget(QLabel('المفتاح:'), 0, 2)
        grid.addWidget(self.key_input, 0, 3)
        grid.addWidget(QLabel('القضبان (Rails):'), 1, 0)
        grid.addWidget(self.rails_input, 1, 1)
        grid.addWidget(QLabel('العملية:'), 1, 2)
        grid.addWidget(self.op_cb, 1, 3)
        grid.addWidget(exec_btn, 0, 4, 2, 1)
        grid.addWidget(self.info_lbl, 2, 0, 1, 5)
        layout.addWidget(controls)

        splitter = QSplitter(Qt.Horizontal)
        self.in_text = self._create_console('النص المدخل (Input)')
        self.in_text.editor.setPlainText('Hello Security 2026')
        self.out_text = self._create_console('النتيجة المخرجة (Output)')
        self.out_text.transfer_btn.clicked.connect(lambda: self.in_text.editor.setPlainText(self.out_text.editor.toPlainText()))
        splitter.addWidget(self.in_text)
        splitter.addWidget(self.out_text)
        layout.addWidget(splitter)
        return page

    def on_cipher_select(self, name):
        code = self.cipher_map[name]
        self.info_lbl.setText('الخوارزمية المحددة: ' + name)
        if code == 'RailFence':
            self.rails_input.setEnabled(True)
            self.key_input.setEnabled(False)
        elif code == 'Hill':
            self.rails_input.setEnabled(False)
            self.key_input.setEnabled(True)
            if self.key_input.text().isdigit() or self.key_input.text() == '3':
                self.key_input.setText('HILL')
        elif code in ['Vigenere', 'Playfair', 'Vernam', 'CipherC']:
            self.rails_input.setEnabled(False)
            self.key_input.setEnabled(True)
            if self.key_input.text().isdigit(): self.key_input.setText('SECRETKEY')
        elif 'AES' in code or code == 'DES':
            self.rails_input.setEnabled(False)
            self.key_input.setEnabled(True)
            if self.key_input.text().isdigit() or self.key_input.text() == '3': self.key_input.setText('Password@2026')
        else:
            self.rails_input.setEnabled(False)
            self.key_input.setEnabled(True)
            if not self.key_input.text().isdigit(): self.key_input.setText('3')

    def run_cipher(self):
        text, key = self.in_text.editor.toPlainText(), self.key_input.text()
        code = self.cipher_map[self.cipher_cb.currentText()]
        is_dec = ('فك' in self.op_cb.currentText())
        if not text:
            QMessageBox.warning(self, 'تنبيه', 'يرجى كتابة نص في مربع الإدخال.')
            return
        try:
            if code == 'Caesar': res = caesar.decrypt(text, int(key)) if is_dec else caesar.encrypt(text, int(key))
            elif code == 'Hill': res = hill.decrypt(text, key) if is_dec else hill.encrypt(text, key)
            elif code == 'Vigenere': res = vigenere.decrypt(text, key) if is_dec else vigenere.encrypt(text, key)
            elif code == 'Playfair': res = playfair.transform(text, key, is_dec)
            elif code == 'RailFence': res = rail_fence.decrypt(text, self.rails_input.value()) if is_dec else rail_fence.encrypt(text, self.rails_input.value())
            elif code == 'Vernam': res = vernam_xor.process(text, key, is_dec)
            elif code == 'CipherC': res = monoalphabetic.process(text, key, is_dec)
            elif code == 'DES': res = des_cipher.process(text, key, is_dec)
            elif code == 'AES-256': res = aes_cipher.process_gcm(text, key, 256, is_dec)
            elif code == 'AES-128': res = aes_cipher.process_gcm(text, key, 128, is_dec)
            else: res = ''
            self.out_text.editor.setPlainText(res)
        except Exception as err:
            QMessageBox.critical(self, 'خطأ في المعالجة', str(err))

    def cracker_tab(self):
        page = QWidget()
        layout = QVBoxLayout(page)
        info = QLabel('محرك فحص واستنتاج شفرة قيصر (Caesar Brute-Force Testing)')
        info.setStyleSheet("color:" + CYAN + "; font-size:14px; font-weight:bold;")
        layout.addWidget(info)
        splitter = QSplitter(Qt.Horizontal)
        left = self._create_console('النص المشفر (Ciphertext)')
        right = self._create_console('كافة الاحتمالات الرياضية الـ 26')
        splitter.addWidget(left)
        splitter.addWidget(right)
        layout.addWidget(splitter)
        btn = QPushButton('☠ فحص وتوليد جميع الاحتمالات فوراً')
        btn.setStyleSheet("background:" + RED + "; color:#ffffff; font-weight:bold; border-radius:6px; padding:10px;")
        btn.clicked.connect(lambda: right.editor.setPlainText(caesar.brute_force(left.editor.toPlainText())))
        layout.addWidget(btn)
        return page

    def hash_tab(self):
        page = QWidget()
        layout = QVBoxLayout(page)
        controls = QFrame()
        controls.setStyleSheet("background:" + PANEL + "; border:1px solid " + BORDER + "; border-radius:10px;")
        grid = QHBoxLayout(controls)
        self.hash_cb = QComboBox()
        self.hash_cb.addItems(['SHA-256', 'SHA-512', 'MD5', 'SHA-1', 'Base64 Encode', 'Base64 Decode', 'Hex Encode', 'Hex Decode'])
        run_btn = QPushButton('⚡ استخراج البصمة / المعالجة')
        run_btn.setStyleSheet("background:" + CYAN + "; color:#ffffff; font-weight:bold; border-radius:6px; padding:8px 16px;")
        run_btn.clicked.connect(self.run_hash)
        grid.addWidget(QLabel('اختر الدالة:'))
        grid.addWidget(self.hash_cb, 1)
        grid.addWidget(run_btn)
        layout.addWidget(controls)
        splitter = QSplitter(Qt.Horizontal)
        self.h_in = self._create_console('البيانات المدخلة')
        self.h_in.editor.setPlainText('mohammed')
        self.h_out = self._create_console('البصمة الرقمية أو النص المحول')
        splitter.addWidget(self.h_in)
        splitter.addWidget(self.h_out)
        layout.addWidget(splitter)
        return page

    def run_hash(self):
        txt = self.h_in.editor.toPlainText()
        if not txt:
            QMessageBox.warning(self, 'تنبيه', 'أدخل النص أولاً.')
            return
        choice = self.hash_cb.currentText()
        try:
            if 'Encode' in choice or 'Decode' in choice: res = hashing_encoding.process_encoding(txt, choice)
            else: res = hashing_encoding.calculate_hash(txt, choice)
            self.h_out.editor.setPlainText(res)
        except Exception as err:
            QMessageBox.critical(self, 'خطأ', str(err))

    def _create_console(self, title):
        frame = QFrame()
        frame.setStyleSheet("background:" + PANEL + "; border:1px solid " + BORDER + "; border-radius:8px;")
        l = QVBoxLayout(frame)
        lbl = QLabel(title)
        lbl.setStyleSheet("color:" + CYAN + "; font-weight:bold;")
        l.addWidget(lbl)
        frame.editor = QTextEdit()
        frame.editor.setStyleSheet("background:#080D16; color:" + TEXT + "; border:1px solid " + BORDER + "; border-radius:6px; font-family:monospace;")
        l.addWidget(frame.editor)
        btns = QHBoxLayout()
        copy_btn = QPushButton('نسخ')
        copy_btn.clicked.connect(lambda: QApplication.clipboard().setText(frame.editor.toPlainText()))
        clear_btn = QPushButton('مسح')
        clear_btn.clicked.connect(frame.editor.clear)
        frame.transfer_btn = QPushButton('نقل للإدخال')
        for b in [copy_btn, clear_btn, frame.transfer_btn]:
            b.setStyleSheet("background:" + BORDER + "; color:" + TEXT + "; border-radius:4px; padding:4px 10px;")
            btns.addWidget(b)
        l.addLayout(btns)
        return frame
