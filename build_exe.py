"""
=============================================================================
CipherSphere — سكربت بناء الملف التنفيذي (.exe) والتجميع المقفل
=============================================================================
إعداد الطلاب: محمد غالب العصيمي & عرفات الكاملي
تحت إشراف الأستاذة: سبأ زمام
=============================================================================
"""

import subprocess
import sys
import os
import shutil

def build():
    print("=" * 60)
    print("  بدء بناء ملف CipherSphere.exe الخالي من واجهة الكونسول...")
    print("=" * 60)
    
    cmd = [
        sys.executable, "-m", "PyInstaller",
        "--noconsole",
        "--onefile",
        "--name=CipherSphere",
        "--add-data=ciphers;ciphers",
        "--clean",
        "main.py"
    ]
    
    result = subprocess.run(cmd)
    
    if result.returncode == 0:
        exe_path = os.path.abspath(os.path.join("dist", "CipherSphere.exe"))
        print("\n" + "═" * 60)
        print("✓ تم بناء الملف التنفيذي بنجاح!")
        print(f"📍 المسار: {exe_path}")
        print("═" * 60)
    else:
        print("\n❌ فشل البناء! يرجى التأكد من تثبيت pyinstaller.")

if __name__ == "__main__":
    build()
