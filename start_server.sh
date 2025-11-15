#!/bin/bash

echo "Зупинка старих процесів на порту 5000..."
lsof -ti :5000 | xargs kill -9 2>/dev/null || echo "Процеси не знайдено"

echo ""
echo "Запуск сервера..."
echo ""

python3 app.py

