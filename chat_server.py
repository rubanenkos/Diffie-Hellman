"""
Сервер для багатокористувацького чату з підтримкою обміну ключами Діффі-Хеллмана
"""
import socket
import threading
import json
import time
from diffie_hellman import DiffieHellman


class ChatServer:
    """
    Сервер чату, що підтримує підключення кількох клієнтів
    """
    
    def __init__(self, host='localhost', port=8888):
        self.host = host
        self.port = port
        self.server_socket = None
        self.clients = {}  # {client_socket: {'name': str, 'dh': DiffieHellman, 'public_key': int}}
        self.lock = threading.Lock()
        self.running = False
    
    def start(self):
        """
        Запускає сервер
        """
        self.server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.server_socket.bind((self.host, self.port))
        self.server_socket.listen(5)
        self.running = True
        
        print(f"Сервер чату запущено на {self.host}:{self.port}")
        print("Очікування підключень...")
        
        while self.running:
            try:
                client_socket, address = self.server_socket.accept()
                print(f"Нове підключення від {address}")
                
                # Створюємо окремий потік для кожного клієнта
                client_thread = threading.Thread(
                    target=self.handle_client,
                    args=(client_socket, address)
                )
                client_thread.daemon = True
                client_thread.start()
                
            except Exception as e:
                if self.running:
                    print(f"Помилка при прийнятті підключення: {e}")
    
    def handle_client(self, client_socket, address):
        """
        Обробляє підключення клієнта
        
        Args:
            client_socket: сокет клієнта
            address: адреса клієнта
        """
        try:
            # Очікуємо ім'я користувача
            data = client_socket.recv(1024).decode('utf-8')
            if not data:
                return
            
            message = json.loads(data)
            
            if message.get('type') == 'join':
                username = message.get('username', f'User_{len(self.clients)}')
                
                # Створюємо екземпляр Діффі-Хеллмана для клієнта
                dh = DiffieHellman()
                dh.generate_private_key()
                dh.generate_public_key()
                
                with self.lock:
                    self.clients[client_socket] = {
                        'name': username,
                        'dh': dh,
                        'public_key': dh.public_key,
                        'address': address
                    }
                
                # Відправляємо підтвердження підключення та публічний ключ сервера
                response = {
                    'type': 'joined',
                    'message': f'Ви успішно підключилися як {username}',
                    'server_public_key': dh.public_key,
                    'server_p': dh.p,
                    'server_g': dh.g
                }
                client_socket.send(json.dumps(response).encode('utf-8'))
                
                # Повідомляємо інших користувачів про нового учасника
                self.broadcast_message({
                    'type': 'user_joined',
                    'username': username,
                    'message': f'{username} приєднався до чату'
                }, exclude=client_socket)
                
                # Відправляємо список поточних користувачів
                self.send_user_list(client_socket)
                
                print(f"Користувач {username} підключився")
                
                # Обробляємо повідомлення від клієнта
                while self.running:
                    data = client_socket.recv(4096).decode('utf-8')
                    if not data:
                        break
                    
                    try:
                        message = json.loads(data)
                        self.process_message(client_socket, message)
                    except json.JSONDecodeError:
                        continue
                        
        except Exception as e:
            print(f"Помилка при обробці клієнта {address}: {e}")
        finally:
            self.disconnect_client(client_socket)
    
    def process_message(self, client_socket, message):
        """
        Обробляє повідомлення від клієнта
        
        Args:
            client_socket: сокет клієнта
            message: словник з повідомленням
        """
        msg_type = message.get('type')
        
        if msg_type == 'chat':
            # Звичайне повідомлення в чат
            username = self.clients.get(client_socket, {}).get('name', 'Unknown')
            chat_message = {
                'type': 'chat',
                'username': username,
                'message': message.get('message', ''),
                'timestamp': time.strftime('%H:%M:%S')
            }
            self.broadcast_message(chat_message, exclude=client_socket)
            
        elif msg_type == 'key_exchange':
            # Обмін ключами Діффі-Хеллмана між клієнтами
            target_username = message.get('target_username')
            client_public_key = message.get('public_key')
            
            # Знаходимо цільового клієнта
            target_socket = None
            for sock, client_info in self.clients.items():
                if client_info['name'] == target_username:
                    target_socket = sock
                    break
            
            if target_socket:
                sender_name = self.clients.get(client_socket, {}).get('name', 'Unknown')
                # Пересилаємо публічний ключ цільовому клієнту
                key_message = {
                    'type': 'key_exchange',
                    'from_username': sender_name,
                    'public_key': client_public_key
                }
                target_socket.send(json.dumps(key_message).encode('utf-8'))
    
    def send_user_list(self, client_socket):
        """
        Відправляє список поточних користувачів клієнту
        
        Args:
            client_socket: сокет клієнта
        """
        with self.lock:
            users = [info['name'] for info in self.clients.values()]
        
        message = {
            'type': 'user_list',
            'users': users
        }
        client_socket.send(json.dumps(message).encode('utf-8'))
    
    def broadcast_message(self, message, exclude=None):
        """
        Розсилає повідомлення всім клієнтам, крім виключеного
        
        Args:
            message: словник з повідомленням
            exclude: сокет клієнта, якому не потрібно відправляти повідомлення
        """
        with self.lock:
            disconnected = []
            for client_socket in self.clients:
                if client_socket != exclude:
                    try:
                        client_socket.send(json.dumps(message).encode('utf-8'))
                    except:
                        disconnected.append(client_socket)
            
            # Видаляємо відключених клієнтів
            for sock in disconnected:
                self.disconnect_client(sock)
    
    def disconnect_client(self, client_socket):
        """
        Відключає клієнта та повідомляє інших
        
        Args:
            client_socket: сокет клієнта
        """
        if client_socket in self.clients:
            username = self.clients[client_socket]['name']
            with self.lock:
                del self.clients[client_socket]
            
            try:
                client_socket.close()
            except:
                pass
            
            # Повідомляємо інших користувачів
            self.broadcast_message({
                'type': 'user_left',
                'username': username,
                'message': f'{username} покинув чат'
            })
            
            print(f"Користувач {username} відключився")
    
    def stop(self):
        """
        Зупиняє сервер
        """
        self.running = False
        if self.server_socket:
            self.server_socket.close()
        print("Сервер зупинено")


if __name__ == "__main__":
    server = ChatServer(host='localhost', port=8888)
    try:
        server.start()
    except KeyboardInterrupt:
        print("\nЗупинка сервера...")
        server.stop()

