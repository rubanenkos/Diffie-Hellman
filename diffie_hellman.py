"""
Реалізація алгоритму обміну ключами Діффі-Хеллмана
"""
import secrets
import hashlib


class DiffieHellman:
    """
    Клас для реалізації протоколу обміну ключами Діффі-Хеллмана
    """
    
    # Стандартні параметри для Діффі-Хеллмана (RFC 3526, 2048-bit MODP Group)
    # Для спрощення використовуємо менші значення
    DEFAULT_P = 0xFFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3BE39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF6955817183995497CEA956AE515D2261898FA051015728E5A8AAAC42DAD33170D04507A33A85521ABDF1CBA64ECFB850458DBEF0A8AEA71575D060C7DB3970F85A6E1E4C7ABF5AE8CDB0933D71E8C94E04A25619DCEE3D2261AD2EE6BF12FFA06D98A0864D87602733EC86A64521F2B18177B200CBBE117577A615D6C770988C0BAD946E208E24FA074E5AB3143DB5BFCE0FD108E4B82D120A93AD2CAFFFFFFFFFFFFFFFF
    
    DEFAULT_G = 2
    
    def __init__(self, p=None, g=None):
        """
        Ініціалізація параметрів Діффі-Хеллмана
        
        Args:
            p: просте число (модуль), якщо None - використовується DEFAULT_P
            g: генератор (база), якщо None - використовується DEFAULT_G
        """
        self.p = p if p is not None else self.DEFAULT_P
        self.g = g if g is not None else self.DEFAULT_G
        self.private_key = None
        self.public_key = None
        self.shared_secret = None
    
    def generate_private_key(self):
        """
        Генерує приватний ключ (випадкове число менше p)
        """
        # Генеруємо приватний ключ довжиною 256 біт
        self.private_key = secrets.randbits(256) % (self.p - 1) + 1
        return self.private_key
    
    def generate_public_key(self):
        """
        Генерує публічний ключ: g^private_key mod p
        """
        if self.private_key is None:
            self.generate_private_key()
        
        # Обчислюємо публічний ключ
        self.public_key = pow(self.g, self.private_key, self.p)
        return self.public_key
    
    def compute_shared_secret(self, other_public_key):
        """
        Обчислює спільний секрет: other_public_key^private_key mod p
        
        Args:
            other_public_key: публічний ключ іншого учасника
            
        Returns:
            Спільний секрет у вигляді байтів (SHA-256 хеш)
        """
        if self.private_key is None:
            raise ValueError("Приватний ключ не згенеровано")
        
        # Обчислюємо спільний секрет
        shared_secret_int = pow(other_public_key, self.private_key, self.p)
        
        # Конвертуємо в байти та хешуємо для отримання фіксованої довжини
        shared_secret_bytes = shared_secret_int.to_bytes(
            (shared_secret_int.bit_length() + 7) // 8, 
            byteorder='big'
        )
        
        # Використовуємо SHA-256 для отримання ключа фіксованої довжини
        self.shared_secret = hashlib.sha256(shared_secret_bytes).digest()
        
        return self.shared_secret
    
    def get_shared_secret_hex(self):
        """
        Повертає спільний секрет у вигляді hex-рядка
        """
        if self.shared_secret is None:
            return None
        return self.shared_secret.hex()


def test_diffie_hellman():
    """
    Тестова функція для перевірки роботи алгоритму
    """
    print("Тестування алгоритму Діффі-Хеллмана...")
    
    # Створюємо два екземпляри для двох учасників
    alice = DiffieHellman()
    bob = DiffieHellman()
    
    # Генеруємо ключі
    alice.generate_private_key()
    alice.generate_public_key()
    
    bob.generate_private_key()
    bob.generate_public_key()
    
    print(f"Аліса - приватний ключ: {alice.private_key}")
    print(f"Аліса - публічний ключ: {alice.public_key}")
    print(f"Боб - приватний ключ: {bob.private_key}")
    print(f"Боб - публічний ключ: {bob.public_key}")
    
    # Обмінюємося публічними ключами та обчислюємо спільний секрет
    alice_secret = alice.compute_shared_secret(bob.public_key)
    bob_secret = bob.compute_shared_secret(alice.public_key)
    
    print(f"\nАліса - спільний секрет: {alice.get_shared_secret_hex()}")
    print(f"Боб - спільний секрет: {bob.get_shared_secret_hex()}")
    
    # Перевіряємо, що секрети співпадають
    if alice_secret == bob_secret:
        print("\n✓ Тест пройдено! Спільні секрети співпадають.")
    else:
        print("\n✗ Тест не пройдено! Спільні секрети не співпадають.")
    
    return alice_secret == bob_secret


if __name__ == "__main__":
    test_diffie_hellman()

