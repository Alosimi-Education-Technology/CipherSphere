"""
CipherSphere — نقطة التشغيل الرئيسية (PyQt6)
"""
import sys
from PyQt6.QtWidgets import QApplication
from PyQt6.QtGui import QFont
from main_gui import CipherSphereApp


def main():
    app = QApplication(sys.argv)
    app.setApplicationName("CipherSphere")
    app.setOrganizationName("CipherSphere Academy")
    font = QFont("Segoe UI", 11)
    app.setFont(font)
    window = CipherSphereApp()
    window.show()
    sys.exit(app.exec())


if __name__ == "__main__":
    main()
