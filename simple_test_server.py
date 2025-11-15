"""
Простий тестовий сервер без SocketIO для діагностики проблеми 403
"""
import os
from flask import Flask, jsonify, make_response

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
TEMPLATES_DIR = os.path.join(BASE_DIR, 'templates')

app = Flask(__name__, template_folder=TEMPLATES_DIR)
app.config['SECRET_KEY'] = 'test_key'

@app.after_request
def after_request(response):
    response.headers.add('Access-Control-Allow-Origin', '*')
    response.headers.add('Access-Control-Allow-Headers', '*')
    response.headers.add('Access-Control-Allow-Methods', '*')
    return response

@app.route('/test')
def test():
    return jsonify({
        'status': 'ok',
        'message': 'Простий тестовий сервер працює',
        'templates_dir': TEMPLATES_DIR
    })

@app.route('/')
def index():
    template_path = os.path.join(TEMPLATES_DIR, 'index.html')
    if os.path.exists(template_path):
        with open(template_path, 'r', encoding='utf-8') as f:
            return f.read()
    return "Template not found", 404

if __name__ == '__main__':
    print("Запуск простого тестового сервера на http://localhost:5001")
    print("Це допоможе визначити, чи проблема в SocketIO")
    app.run(host='0.0.0.0', port=5001, debug=True)

