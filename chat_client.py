"""
Клієнт для підключення до чату з підтримкою обміну ключами Діффі-Хеллмана
"""
import socket
import json
import threading
from diffie_hellman import DiffieHellman


class ChatClient:
    """
    Клієнт для підключення до сервера чату
    """
    
    def __init__(self, host='localhost', port=8888):
        self.host = host
        self.port = port
        self.socket = None
        self.username = None
        self.dh = None
        self.server_public_key = None
        self.shared_secrets = {}  # {username: shared_secret}
        self.running = False
    
    def connect(self, username):
        """
        Підключається до сервера
        
        Args:
            username: ім'я користувача
        """
        try:
            self.username = username
            self.socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.socket.connect((self.host, self.port))
            
            # Відправляємо запит на підключення
            join_message = {
                'type': 'join',
                'username': username
            }
            self.socket.send(json.dumps(join_message).encode('utf-8'))
            
            # Отримуємо відповідь від сервера
            response = self.socket.recv(1024).decode('utf-8')
            server_response = json.loads(response)
            
            if server_response.get('type') == 'joined':
                # Ініціалізуємо Діффі-Хеллмана з параметрами сервера
                self.dh = DiffieHellman(
                    p=server_response.get('server_p'),
                    g=server_response.get('server_g')
                )
                self.dh.generate_private_key()
                self.dh.generate_public_key()
                self.server_public_key = server_response.get('server_public_key')
                
                # Обчислюємо спільний секрет з сервером
                self.dh.compute_shared_secret(self.server_public_key)
                
                print(server_response.get('message'))
                self.running = True
                
                # Запускаємо потік для отримання повідомлень
                receive_thread = threading.Thread(target=self.receive_messages)
                receive_thread.daemon = True
                receive_thread.start()
                
                return True
            else:
                print(f"Помилка підключення: {server_response}")
                return False
                
        except Exception as e:
            print(f"Помилка при підключенні: {e}")
            return False
    
    def receive_messages(self):
        """
        Отримує повідомлення від сервера
        """
        while self.running:
            try:
                data = self.socket.recv(4096).decode('utf-8')
                if not data:
                    break
                
                message = json.loads(data)
                self.handle_message(message)
                
            except json.JSONDecodeError:
                continue
            except Exception as e:
                if self.running:
                    print(f"Помилка при отриманні повідомлення: {e}")
                break
    
    def handle_message(self, message):
        """
        Обробляє отримане повідомлення
        
        Args:
            message: словник з повідомленням
        """
        msg_type = message.get('type')
        
        if msg_type == 'chat':
            username = message.get('username', 'Unknown')
            msg = message.get('message', '')
            timestamp = message.get('timestamp', '')
            print(f"[{timestamp}] {username}: {msg}")
            
        elif msg_type == 'user_joined':
            print(f"→ {message.get('message', '')}")
            
        elif msg_type == 'user_left':
            print(f"← {message.get('message', '')}")
            
        elif msg_type == 'user_list':
            users = message.get('users', [])
            print(f"Користувачі в чаті: {', '.join(users)}")
            
        elif msg_type == 'key_exchange':
            # Отримали публічний ключ від іншого користувача
            from_username = message.get('from_username')
            public_key = message.get('public_key')
            
            # Обчислюємо спільний секрет
            shared_secret = self.dh.compute_shared_secret(public_key)
            self.shared_secrets[from_username] = shared_secret
            
            print(f"✓ Спільний секрет з {from_username} встановлено: {shared_secret.hex()[:16]}...")
    
    def send_message(self, message):
        """
        Відправляє повідомлення в чат
        
        Args:
            message: текст повідомлення
        """
        if not self.running:
            print("Не підключено до сервера")
            return
        
        chat_message = {
            'type': 'chat',
            'message': message
        }
        
        try:
            self.socket.send(json.dumps(chat_message).encode('utf-8'))
        except Exception as e:
            print(f"Помилка при відправці повідомлення: {e}")
    
    def exchange_key(self, target_username):
        """
        Ініціює обмін ключами Діффі-Хеллмана з іншим користувачем
        
        Args:
            target_username: ім'я цільового користувача
        """
        if not self.running or not self.dh:
            print("Не підключено до сервера")
            return
        
        key_message = {
            'type': 'key_exchange',
            'target_username': target_username,
            'public_key': self.dh.public_key
        }
        
        try:
            self.socket.send(json.dumps(key_message).encode('utf-8'))
            print(f"Запит на обмін ключами відправлено до {target_username}")
        except Exception as e:
            print(f"Помилка при відправці запиту: {e}")
    
    def disconnect(self):
        """
        Відключається від сервера
        """
        self.running = False
        if self.socket:
            try:
                self.socket.close()
            except:
                pass
        print("Відключено від сервера")


if __name__ == "__main__":
    # Простий CLI інтерфейс для тестування
    print("=== Клієнт чату ===")
    username = input("Введіть ваше ім'я: ")
    
    client = ChatClient()
    if client.connect(username):
        print("\nКоманди:")
        print("  /key <username> - обмінятися ключами з користувачем")
        print("  /quit - вийти з чату")
        print("\nВведіть повідомлення або команду:\n")
        
        try:
            while True:
                user_input = input()
                
                if user_input.startswith('/quit'):
                    break
                elif user_input.startswith('/key '):
                    target = user_input.split(' ', 1)[1]
                    client.exchange_key(target)
                else:
                    client.send_message(user_input)
        except KeyboardInterrupt:
            pass
        finally:
            client.disconnect()

