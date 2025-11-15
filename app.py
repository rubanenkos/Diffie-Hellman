"""
Веб-додаток для тестування чату з обміном ключами Діффі-Хеллмана
"""
import os
from flask import Flask, render_template, request, jsonify, make_response
from flask_socketio import SocketIO, emit, disconnect
import threading
import json
from diffie_hellman import DiffieHellman

# Отримуємо абсолютний шлях до директорії проєкту
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
TEMPLATES_DIR = os.path.join(BASE_DIR, 'templates')

app = Flask(__name__, template_folder=TEMPLATES_DIR)
app.config['SECRET_KEY'] = 'secret_key_for_dh_chat'
# Дозволяємо всі методи та заголовки
app.config['SEND_FILE_MAX_AGE_DEFAULT'] = 0
socketio = SocketIO(app, cors_allowed_origins="*", logger=True, engineio_logger=True)


# Додаємо CORS заголовки до всіх відповідей
@app.after_request
def after_request(response):
    response.headers.add('Access-Control-Allow-Origin', '*')
    response.headers.add('Access-Control-Allow-Headers', 'Content-Type,Authorization')
    response.headers.add('Access-Control-Allow-Methods', 'GET,PUT,POST,DELETE,OPTIONS')
    return response


# Обробка OPTIONS запитів для CORS
@app.before_request
def handle_preflight():
    if request.method == "OPTIONS":
        response = make_response()
        response.headers.add("Access-Control-Allow-Origin", "*")
        response.headers.add('Access-Control-Allow-Headers', "*")
        response.headers.add('Access-Control-Allow-Methods', "*")
        return response

# Зберігання підключених користувачів: {socket_id: {'username': str, 'dh': DiffieHellman}}
connected_users = {}
# Зберігання спільних секретів (для майбутнього використання на сервері, якщо потрібно)
# Наразі шифрування відбувається на клієнті
shared_secrets = {}


@app.route('/', methods=['GET', 'OPTIONS'])
def index():
    """Головна сторінка"""
    if request.method == 'OPTIONS':
        response = make_response()
        response.headers.add("Access-Control-Allow-Origin", "*")
        response.headers.add('Access-Control-Allow-Headers', "*")
        response.headers.add('Access-Control-Allow-Methods', "*")
        return response
    
    try:
        template_path = os.path.join(TEMPLATES_DIR, 'index.html')
        if not os.path.exists(template_path):
            return f"Файл шаблону не знайдено: {template_path}", 404
        return render_template('index.html')
    except Exception as e:
        import traceback
        error_msg = f"Помилка завантаження шаблону: {str(e)}\n{traceback.format_exc()}"
        print(error_msg)
        return error_msg, 500


@app.route('/test', methods=['GET', 'OPTIONS'])
def test():
    """Тестовий роут для перевірки роботи сервера"""
    if request.method == 'OPTIONS':
        response = make_response()
        response.headers.add("Access-Control-Allow-Origin", "*")
        response.headers.add('Access-Control-Allow-Headers', "*")
        response.headers.add('Access-Control-Allow-Methods', "*")
        return response
    
    return jsonify({
        'status': 'ok',
        'message': 'Сервер працює',
        'templates_dir': TEMPLATES_DIR,
        'template_exists': os.path.exists(os.path.join(TEMPLATES_DIR, 'index.html')),
        'method': request.method,
        'headers': dict(request.headers)
    })


@socketio.on('connect')
def handle_connect():
    """Обробка підключення клієнта"""
    print(f"Клієнт підключився: {request.sid}")
    emit('connected', {'message': 'Підключено до сервера'})


@socketio.on('disconnect')
def handle_disconnect():
    """Обробка відключення клієнта"""
    if request.sid in connected_users:
        username = connected_users[request.sid]['username']
        del connected_users[request.sid]
        # Повідомляємо інших користувачів
        socketio.emit('user_left', {
            'username': username,
            'message': f'{username} покинув чат'
        })
        # Оновлюємо список користувачів
        update_user_list()
    print(f"Клієнт відключився: {request.sid}")


@socketio.on('join')
def handle_join(data):
    """Обробка підключення користувача до чату"""
    username = data.get('username', 'Unknown')
    
    # Створюємо екземпляр Діффі-Хеллмана для користувача
    dh = DiffieHellman()
    dh.generate_private_key()
    dh.generate_public_key()
    
    connected_users[request.sid] = {
        'username': username,
        'dh': dh
    }
    
    # Ініціалізуємо словник спільних секретів для нового користувача
    if username not in shared_secrets:
        shared_secrets[username] = {}
    
    print(f"Користувач {username} приєднався")
    
    emit('joined', {
        'username': username,
        'message': f'Ви підключилися як {username}',
        'server_public_key': str(dh.public_key),
        'server_p': str(dh.p),
        'server_g': str(dh.g)
    })
    
    # Повідомляємо інших користувачів
    socketio.emit('user_joined', {
        'username': username,
        'message': f'{username} приєднався до чату'
    }, skip_sid=request.sid)
    
    # Оновлюємо список користувачів
    update_user_list()


@socketio.on('chat_message')
def handle_chat_message(data):
    """Обробка повідомлення в чат"""
    if request.sid not in connected_users:
        return
    
    message = data.get('message', '')
    username = connected_users[request.sid]['username']
    target_username = data.get('target_username')  # Якщо вказано - приватне повідомлення
    
    # Якщо вказано цільового користувача - це приватне зашифроване повідомлення
    if target_username:
        # Приватне зашифроване повідомлення (вже зашифроване на клієнті)
        # Знаходимо цільового користувача
        target_sid = None
        for sid, user_info in connected_users.items():
            if user_info['username'] == target_username:
                target_sid = sid
                break
        
        if target_sid:
            # Пересилаємо зашифроване повідомлення тільки цільовому користувачу
            socketio.emit('private_message', {
                'from_username': username,
                'encrypted_message': message,  # message вже зашифроване на клієнті
                'is_encrypted': True
            }, room=target_sid)
            
            # Підтвердження відправнику
            emit('private_message_sent', {
                'to_username': target_username,
                'message': f'Приватне повідомлення відправлено до {target_username}'
            })
        else:
            emit('error', {'message': f'Користувач {target_username} не знайдено'})
    else:
        # Публічне повідомлення - розсилаємо всім
        socketio.emit('chat_message', {
            'username': username,
            'message': message,
            'is_public': True
        })


@socketio.on('key_exchange_request')
def handle_key_exchange(data):
    """Обробка запиту на обмін ключами"""
    if request.sid not in connected_users:
        return
    
    from_username = connected_users[request.sid]['username']
    to_username = data.get('to_username')
    public_key = data.get('public_key')
    
    # Знаходимо цільового користувача
    target_sid = None
    for sid, user_info in connected_users.items():
        if user_info['username'] == to_username:
            target_sid = sid
            break
    
    if target_sid:
        # Пересилаємо публічний ключ цільовому користувачу
        socketio.emit('key_exchange', {
            'from_username': from_username,
            'public_key': public_key
        }, room=target_sid)
        
        # Також відправляємо підтвердження відправнику
        emit('key_exchange_sent', {
            'to_username': to_username,
            'message': f'Запит на обмін ключами відправлено до {to_username}'
        })


@socketio.on('shared_secret_established')
def handle_shared_secret(data):
    """Обробка встановлення спільного секрету між двома користувачами"""
    if request.sid not in connected_users:
        return
    
    username = connected_users[request.sid]['username']
    other_username = data.get('other_username')
    shared_secret_hex = data.get('shared_secret')
    
    if other_username and shared_secret_hex:
        # Зберігаємо спільний секрет (конвертуємо з hex назад в bytes)
        shared_secret_bytes = bytes.fromhex(shared_secret_hex)
        
        if username not in shared_secrets:
            shared_secrets[username] = {}
        shared_secrets[username][other_username] = shared_secret_bytes
        
        print(f"Спільний секрет встановлено між {username} та {other_username}")


def update_user_list():
    """Оновлює список користувачів для всіх клієнтів"""
    users = [user_info['username'] for user_info in connected_users.values()]
    socketio.emit('user_list', {'users': users})


if __name__ == '__main__':
    # Запускаємо веб-сервер
    print("=" * 60)
    print("Веб-сервер запущено")
    print("=" * 60)
    print("Локальний доступ: http://localhost:5000")
    print("Мережевий доступ: http://0.0.0.0:5000")
    print("Тестовий роут: http://localhost:5000/test")
    print("=" * 60)
    print("Відкрийте браузер і перейдіть на http://localhost:5000")
    print("=" * 60)
    try:
        socketio.run(app, host='0.0.0.0', port=5000, debug=True, allow_unsafe_werkzeug=True)
    except Exception as e:
        print(f"Помилка запуску сервера: {e}")
        import traceback
        traceback.print_exc()

