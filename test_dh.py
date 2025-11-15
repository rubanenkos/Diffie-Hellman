"""
Скрипт для тестування алгоритму Діффі-Хеллмана
"""
from diffie_hellman import test_diffie_hellman

if __name__ == "__main__":
    print("=" * 60)
    print("Тестування алгоритму обміну ключами Діффі-Хеллмана")
    print("=" * 60)
    print()
    
    success = test_diffie_hellman()
    
    print()
    print("=" * 60)
    if success:
        print("✓ Всі тести пройдено успішно!")
    else:
        print("✗ Тести не пройдено!")
    print("=" * 60)

