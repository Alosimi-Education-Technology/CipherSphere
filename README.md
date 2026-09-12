# ◈ CipherSphere — منصة التشفير والأمان السيبراني

**Applied Cryptography Laboratory & Security Suite**

إعداد الطلاب: **محمد غالب العصيمي** | **عرفات الكاملي**  
إشراف الأستاذة: **سبأ زمام**  
قسم: **تقنية المعلومات والأمن السيبراني**

---

## 📖 عن المشروع (About CipherSphere)

**CipherSphere** هي منصة أكاديمية تفاعلية شاملة لمختبر التشفير والأمان السيبراني مبنية باستخدام **Python 3** و **PyQt6**. توفر المنصة محاكاة بصرية وحاسبة رياضية دقيقة لـ 14 خوارزمية تشفير كلاسيكية وحديثة مع متتبع خطوات رياضي لحظي ونظام أنماط بصري (Dark/Light Modes).

---

## ✨ المميزات الرئيسية (Features)

- 🎨 **واجهة هجينة عالية التباين**: دعم كامل للنمط الليلي السيبراني (Dark Mode) والنمط الأبيض النهاري (Light Mode).
- 📏 **مسطرة قيصر التفاعلية**: محاكاة حية لإزاحة الأبجدية وتأثير الإزاحة k مع هجوم القوة الغاشمة (Brute-Force).
- 🧩 **مصفوفة Playfair 5x5 الحية**: تحديث مباشر لمصفوفة الأحرف والـ Digram Substitution.
- 〰️ **مسار التعرج البصري (Rail Fence)**: معاينة الطريق المتموج للأسلاك والسكك.
- 🔀 **التكليف المدمج (Combined Transposition Pipeline)**: ربط خطي بين شفرة سياج السكة والتبديل بمفتاح.
- 🛡️ **AES-128 & DES (64-bit)**: عرض مصفوفة الحالة الحية (4x4 State Matrix) والـ Transformations.
- 🧮 **معمل نظرية الأعداد & RSA**: فحص الأعداد الأولية، غربال أراتوستينيس، خوارزمية أقليدس الموسعة، المعكوس الضربي، وتمهيد RSA.
- 💻 **ملف تنفيذي مستقل (.exe)**: تشغيل مباشر بدون الحاجة لفتح مبوبة الأوامر (Terminal).

---

## 🚀 التشغيل المباشر من الكود المصدر (Running Source Code)

### المتطلبات الأساسية:
- Python 3.10+
- PyQt6

```bash
# تثبيت التبعيات
pip install PyQt6 pyinstaller

# تشغيل التطبيق
python main.py
```

---

## 📦 بناء الملف التنفيذي مستقل (.exe) (Build Executable)

لبناء برنامج `CipherSphere.exe` يعمل بنقرة زر بدون كونسول:

```bash
python build_exe.py
```

ستجد الملف التنفيذي جاهزاً في مجلد `dist/CipherSphere.exe`.

---

## 💾 حزمة التثبيت (Windows Installer Setup)

يمكن تحويل البرنامج إلى حزمة تثبيت رسمية (`CipherSphere_Setup_v1.0.exe`) باستخدام برنامج **Inno Setup** وملف `installer_setup.iss` المرفق مع المشروع.

---

## 📂 هيكلية المشروع (Project Architecture)

```
CipherSphere/
├── ciphers/                    # كافة خوارزميات التشفير والمعاملات الرياضية
│   ├── caesar.py
│   ├── multiplicative.py
│   ├── affine.py
│   ├── vigenere.py
│   ├── autokey.py
│   ├── running_key.py
│   ├── playfair.py
│   ├── rail_fence.py
│   ├── keyed_permutation.py
│   ├── combined_transposition.py
│   ├── des_cipher.py
│   ├── aes_cipher.py
│   ├── hashing_encoding.py
│   ├── number_theory_lab.py
│   └── hill.py
├── main.py                     # نقطة التشغيل الرئيسية
├── main_gui.py                 # الواجهة الرسومية التفاعلية كاملة (PyQt6)
├── build_exe.py                # سكربت التجميع إلى .exe
├── installer_setup.iss         # سكربت حزمة التثبيت (Inno Setup)
├── .gitignore                  # ملف استبعاد الملفات المؤقتة لـ GitHub
└── README.md                   # توثيق المشروع
```

---
© 2026 CipherSphere — قسم تقنية المعلومات & الأمن السيبراني.
