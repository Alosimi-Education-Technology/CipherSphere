"""
=============================================================================
مشروع التشفير والأمان السيبراني — CipherSphere
شفرة فيرنام / إكس أور (Vernam / XOR Cipher)
=============================================================================
إعداد الطلاب: محمد غالب العصيمي & عرفات الكاملي
تحت إشراف الأستاذة: سبأ زمام
القسم: تقنية المعلومات & الأمن السيبراني
-----------------------------------------------------------------------------
شرح فكرة الشفرة للمناقشة:
- تعتمد على عملية XOR التناظرية بين البايتات (A XOR B XOR B = A).
- إذا كان المفتاح عشوائياً وبنفس طول النص واستخدم مرة واحدة فقط تتحول إلى (One-Time Pad - OTP)
  وهي الشفرة الوحيدة غير القابلة للكسر عسكرياً ورياضياً (Unbreakable).
=============================================================================
"""

def process(text: str, key: str, decrypt: bool = False) -> str:
    """تشفير وفك تشفير XOR التناظري"""
    if not key:
        raise ValueError('مفتاح Vernam / XOR مطلوب.')
    if not decrypt:
        data, k = text.encode('utf-8'), key.encode('utf-8')
        # دالة XOR البتية: data[i] ^ k[i % len(k)]
        return bytes(data[i] ^ k[i % len(k)] for i in range(len(data))).hex()
    else:
        try:
            data, k = bytes.fromhex(text.strip()), key.encode('utf-8')
            return bytes(data[i] ^ k[i % len(k)] for i in range(len(data))).decode('utf-8', errors='replace')
        except Exception:
            raise ValueError('بيانات فك تشفير XOR يجب أن تكون سداسية عشرية صالحة.')
