#!/bin/bash
echo "Зупинка процесів Python на порту 5000..."
lsof -ti :5000 | xargs kill -9 2>/dev/null || echo "Процеси не знайдено або вже зупинено"
echo "Готово!"
