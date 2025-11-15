# Алгоритм Діффі-Хеллмана: Детальний опис роботи в чаті

## Зміст
1. [Теоретична основа](#теоретична-основа)
2. [Реалізація в проєкті](#реалізація-в-проєкті)
3. [Покроковий процес обміну ключами](#покроковий-процес-обміну-ключами)
4. [Шифрування повідомлень](#шифрування-повідомлень)
5. [Приклад роботи](#приклад-роботи)

---

## Теоретична основа

### Що таке алгоритм Діффі-Хеллмана?

Алгоритм Діффі-Хеллмана (Diffie-Hellman Key Exchange) — це протокол криптографічного обміну ключами, який дозволяє двом сторонам встановити спільний секретний ключ через незахищений канал зв'язку.

### Математична основа

Алгоритм базується на складності обчислення дискретного логарифму в скінченних полях.

**Основні параметри:**
- **p** — велике просте число (модуль)
- **g** — генератор (примітивний корінь) за модулем p
- **a** — приватний ключ користувача A (випадкове число)
- **b** — приватний ключ користувача B (випадкове число)

**Публічні ключі:**
- **A_public = g^a mod p** — публічний ключ користувача A
- **B_public = g^b mod p** — публічний ключ користувача B

**Спільний секрет:**
- **A** обчислює: **shared_secret = B_public^a mod p = (g^b)^a mod p = g^(ab) mod p**
- **B** обчислює: **shared_secret = A_public^b mod p = (g^a)^b mod p = g^(ab) mod p**

Обидва користувачі отримують однаковий спільний секрет **g^(ab) mod p**, не розкриваючи свої приватні ключі!

---

## Реалізація в проєкті

### Клас DiffieHellman

У файлі `diffie_hellman.py` реалізовано клас `DiffieHellman`:

```python
class DiffieHellman:
    DEFAULT_P = 0xFFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3BE39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF6955817183995497CEA956AE515D2261898FA051015728E5A8AAAC42DAD33170D04507A33A85521ABDF1CBA64ECFB850458DBEF0A8AEA71575D060C7DB3970F85A6E1E4C7ABF5AE8CDB0933D71E8C94E04A25619DCEE3D2261AD2EE6BF12FFA06D98A0864D87602733EC86A64521F2B18177B200CBBE117577A615D6C770988C0BAD946E208E24FA074E5AB3143DB5BFCE0FD108E4B82D120A93AD2CAFFFFFFFFFFFFFFFF
    
    DEFAULT_G = 2
```

**Параметри:**
- `DEFAULT_P` — стандартне просте число (2048-бітне, з RFC 3526)
- `DEFAULT_G = 2` — генератор

**Методи класу:**

1. **`generate_private_key()`** — генерує випадковий приватний ключ
   ```python
   self.private_key = secrets.randbits(256) % (self.p - 1) + 1
   ```

2. **`generate_public_key()`** — обчислює публічний ключ
   ```python
   self.public_key = pow(self.g, self.private_key, self.p)
   ```

3. **`compute_shared_secret(other_public_key)`** — обчислює спільний секрет
   ```python
   shared_secret_int = pow(other_public_key, self.private_key, self.p)
   shared_secret_bytes = shared_secret_int.to_bytes(...)
   self.shared_secret = hashlib.sha256(shared_secret_bytes).digest()
   ```

---

## Покроковий процес обміну ключами

### Сценарій: Користувач A хоче обмінятися ключами з користувачем B

#### Крок 1: Ініціалізація (на клієнті)

Коли користувач підключається до чату, сервер створює екземпляр Діффі-Хеллмана:

```javascript
// На клієнті (JavaScript)
function initDiffieHellman(serverP, serverG) {
    dh = {
        p: BigInt(serverP),
        g: BigInt(serverG),
        privateKey: null,
        publicKey: null
    };
    
    // Генеруємо приватний ключ
    const maxPrivateKey = dh.p - 1n;
    const randomBytes = new Uint8Array(32);
    crypto.getRandomValues(randomBytes);
    let randomBigInt = 0n;
    for (let i = 0; i < randomBytes.length; i++) {
        randomBigInt = (randomBigInt << 8n) | BigInt(randomBytes[i]);
    }
    dh.privateKey = (randomBigInt % maxPrivateKey) + 1n;
    
    // Обчислюємо публічний ключ: g^privateKey mod p
    dh.publicKey = modPow(dh.g, dh.privateKey, dh.p);
}
```

**Результат:**
- Кожен користувач має свій приватний ключ (ніколи не передається)
- Кожен користувач має свій публічний ключ (може бути переданий)

#### Крок 2: A ініціює обмін ключами

Користувач A натискає кнопку "Обмінятися ключем" поруч з ім'ям користувача B:

```javascript
function exchangeKeyWithUser(targetUsername) {
    socket.emit('key_exchange_request', {
        from_username: currentUsername,  // "A"
        to_username: targetUsername,     // "B"
        public_key: dh.publicKey.toString()  // Публічний ключ A
    });
}
```

**Що відбувається:**
- A відправляє свій публічний ключ `A_public = g^a mod p` користувачу B через сервер
- Сервер пересилає публічний ключ A користувачу B

#### Крок 3: B отримує публічний ключ A

Коли B отримує публічний ключ від A:

```javascript
socket.on('key_exchange', (data) => {
    const fromUsername = data.from_username;  // "A"
    const otherPublicKey = BigInt(data.public_key);  // A_public
    
    // Обчислюємо спільний секрет: A_public^b mod p = (g^a)^b mod p = g^(ab) mod p
    const sharedSecret = modPow(otherPublicKey, dh.privateKey, dh.p);
    
    // Зберігаємо спільний секрет
    sharedSecrets[fromUsername + '_bytes'] = sharedSecretToBytes(sharedSecret.toString());
    
    // Автоматично відправляємо свій публічний ключ назад до A
    socket.emit('key_exchange_request', {
        from_username: currentUsername,  // "B"
        to_username: fromUsername,       // "A"
        public_key: dh.publicKey.toString()  // Публічний ключ B
    });
});
```

**Що відбувається:**
- B обчислює спільний секрет: `shared_secret = A_public^b mod p = g^(ab) mod p`
- B автоматично відправляє свій публічний ключ `B_public = g^b mod p` назад до A

#### Крок 4: A отримує публічний ключ B

Коли A отримує публічний ключ від B:

```javascript
socket.on('key_exchange', (data) => {
    const fromUsername = data.from_username;  // "B"
    const otherPublicKey = BigInt(data.public_key);  // B_public
    
    // Обчислюємо спільний секрет: B_public^a mod p = (g^b)^a mod p = g^(ab) mod p
    const sharedSecret = modPow(otherPublicKey, dh.privateKey, dh.p);
    
    // Зберігаємо спільний секрет
    sharedSecrets[fromUsername + '_bytes'] = sharedSecretToBytes(sharedSecret.toString());
    
    // Оновлюємо список користувачів, щоб показати кнопку "Приватно"
    updateUsersList(currentUsersList);
});
```

**Що відбувається:**
- A обчислює спільний секрет: `shared_secret = B_public^a mod p = g^(ab) mod p`
- Тепер обидва користувачі мають однаковий спільний секрет!

#### Крок 5: Конвертація в ключ для шифрування

Спільний секрет (велике число) конвертується в байти та хешується для отримання ключа фіксованої довжини:

```javascript
function sharedSecretToBytes(secretStr) {
    const hex = secretStr.toString(16);
    const paddedHex = hex.length % 2 === 0 ? hex : '0' + hex;
    return new Uint8Array(paddedHex.match(/.{1,2}/g).map(byte => parseInt(byte, 16)));
}
```

Потім використовується SHA-256 для отримання 256-бітного ключа:
```javascript
const key = await crypto.subtle.digest('SHA-256', sharedSecretBytes);
```

---

## Шифрування повідомлень

### Використання спільного секрету

Після встановлення спільного секрету користувачі можуть відправляти приватні зашифровані повідомлення.

### Процес шифрування (на клієнті A)

1. **Користувач A вибирає приватний чат з B:**
   ```javascript
   function selectPrivateUser(username) {
       selectedPrivateUser = username;  // "B"
   }
   ```

2. **A вводить повідомлення та відправляє:**
   ```javascript
   function sendMessage() {
       if (selectedPrivateUser && sharedSecrets[selectedPrivateUser + '_bytes']) {
           // Шифруємо повідомлення
           encryptAES(message, sharedSecrets[selectedPrivateUser + '_bytes'])
               .then(encrypted => {
                   socket.emit('chat_message', {
                       username: currentUsername,
                       message: encrypted,  // Зашифроване повідомлення
                       target_username: selectedPrivateUser
                   });
               });
       }
   }
   ```

3. **Шифрування за допомогою AES-CBC:**
   ```javascript
   async function encryptAES(message, keyBytes) {
       // Використовуємо SHA-256 для отримання ключа фіксованої довжини
       const key = await crypto.subtle.importKey(
           'raw',
           await crypto.subtle.digest('SHA-256', keyBytes),
           { name: 'AES-CBC', length: 256 },
           false,
           ['encrypt']
       );

       // Генеруємо випадковий IV (Initialization Vector)
       const iv = crypto.getRandomValues(new Uint8Array(16));
       
       // Шифруємо повідомлення
       const encrypted = await crypto.subtle.encrypt(
           { name: 'AES-CBC', iv: iv },
           key,
           new TextEncoder().encode(message)
       );

       // Об'єднуємо IV та зашифровані дані
       const result = new Uint8Array(iv.length + encrypted.byteLength);
       result.set(iv, 0);
       result.set(new Uint8Array(encrypted), iv.length);
       
       return Array.from(result).map(b => b.toString(16).padStart(2, '0')).join('');
   }
   ```

### Процес дешифрування (на клієнті B)

1. **B отримує зашифроване повідомлення:**
   ```javascript
   socket.on('private_message', (data) => {
       const fromUsername = data.from_username;  // "A"
       const encryptedHex = data.encrypted_message;
       
       // Дешифруємо повідомлення
       decryptAES(encryptedHex, sharedSecrets[fromUsername + '_bytes'])
           .then(decrypted => {
               addMessage(fromUsername, decrypted, false, true);
           });
   });
   ```

2. **Дешифрування:**
   ```javascript
   async function decryptAES(encryptedHex, keyBytes) {
       const encrypted = new Uint8Array(encryptedHex.match(/.{1,2}/g).map(byte => parseInt(byte, 16)));
       
       // Витягуємо IV та зашифровані дані
       const iv = encrypted.slice(0, 16);
       const ciphertext = encrypted.slice(16);
       
       // Створюємо ключ
       const key = await crypto.subtle.importKey(
           'raw',
           await crypto.subtle.digest('SHA-256', keyBytes),
           { name: 'AES-CBC', length: 256 },
           false,
           ['decrypt']
       );

       // Дешифруємо
       const decrypted = await crypto.subtle.decrypt(
           { name: 'AES-CBC', iv: iv },
           key,
           ciphertext
       );

       return new TextDecoder().decode(decrypted);
   }
   ```

### Роль сервера

**Важливо:** Сервер НЕ знає спільний секрет і НЕ може дешифрувати повідомлення!

Сервер тільки:
- Пересилає публічні ключі між користувачами
- Пересилає зашифровані повідомлення тільки цільовому користувачу
- Не зберігає та не обробляє спільні секрети (вони зберігаються тільки на клієнтах)

---

## Приклад роботи

### Сценарій: A відправляє приватне повідомлення B

**Початковий стан:**
- Користувач A: `private_key_a = 12345`, `public_key_a = g^12345 mod p`
- Користувач B: `private_key_b = 67890`, `public_key_b = g^67890 mod p`
- Користувач C: підключений до чату, але не обмінявся ключами

**Крок 1: Обмін ключами між A і B**

1. A натискає "Обмінятися ключем" з B
2. A відправляє `public_key_a` → сервер → B
3. B обчислює: `shared_secret = public_key_a^67890 mod p = g^(12345*67890) mod p`
4. B відправляє `public_key_b` → сервер → A
5. A обчислює: `shared_secret = public_key_b^12345 mod p = g^(67890*12345) mod p`
6. Обидва мають однаковий спільний секрет: `g^(12345*67890) mod p`

**Крок 2: Відправка приватного повідомлення**

1. A натискає "Приватно" поруч з B
2. A вводить повідомлення: "Привіт, B!"
3. Повідомлення шифрується AES-CBC з ключем, отриманим зі спільного секрету
4. Зашифроване повідомлення відправляється на сервер з `target_username = "B"`
5. Сервер пересилає зашифроване повідомлення тільки B
6. B отримує зашифроване повідомлення
7. B дешифрує повідомлення використовуючи спільний секрет
8. B бачить: "Привіт, B!"

**Що бачить C:**
- C НЕ бачить приватне повідомлення між A і B
- C бачить тільки публічні повідомлення

### Безпека

**Чому це безпечно?**

1. **Приватні ключі ніколи не передаються** — тільки публічні ключі
2. **Спільний секрет обчислюється окремо** — кожен користувач обчислює його самостійно
3. **Сервер не знає спільний секрет** — він тільки пересилає дані
4. **Проблема дискретного логарифму** — для великих чисел обчислення `a` з `g^a mod p` практично неможливе

**Потенційні загрози:**

1. **Man-in-the-Middle (MITM) атака** — якщо зловмисник перехопить обмін публічними ключами та підмінить їх
   - **Рішення:** Використання сертифікатів та перевірка публічних ключів (не реалізовано в цьому проєкті)

2. **Слабкі параметри** — використання малих значень p та g
   - **Рішення:** Використання стандартних параметрів (2048-бітне p)

---

## Візуальна схема обміну ключами

```
Користувач A                    Сервер                    Користувач B
     |                            |                            |
     |--- public_key_a ----------->|                            |
     |                            |--- public_key_a ----------->|
     |                            |                            | Обчислює:
     |                            |                            | shared_secret = 
     |                            |                            | public_key_a^b mod p
     |                            |<-- public_key_b ------------|
     |<-- public_key_b ------------|                            |
     | Обчислює:                  |                            |
     | shared_secret =             |                            |
     | public_key_b^a mod p       |                            |
     |                            |                            |
     | Тепер обидва мають однаковий спільний секрет!          |
```

---

## Код реалізації

### Python (сервер)

```python
# diffie_hellman.py
class DiffieHellman:
    def generate_private_key(self):
        self.private_key = secrets.randbits(256) % (self.p - 1) + 1
    
    def generate_public_key(self):
        self.public_key = pow(self.g, self.private_key, self.p)
    
    def compute_shared_secret(self, other_public_key):
        shared_secret_int = pow(other_public_key, self.private_key, self.p)
        shared_secret_bytes = shared_secret_int.to_bytes(...)
        self.shared_secret = hashlib.sha256(shared_secret_bytes).digest()
```

### JavaScript (клієнт)

```javascript
// Модульне піднесення до степеня
function modPow(base, exp, mod) {
    let result = 1n;
    base = base % mod;
    while (exp > 0n) {
        if (exp % 2n === 1n) {
            result = (result * base) % mod;
        }
        exp = exp >> 1n;
        base = (base * base) % mod;
    }
    return result;
}

// Обчислення спільного секрету
const sharedSecret = modPow(otherPublicKey, dh.privateKey, dh.p);
```

---

## Висновок

Алгоритм Діффі-Хеллмана дозволяє двом користувачам встановити спільний секретний ключ через незахищений канал, не розкриваючи свої приватні ключі. У цьому чаті:

1. Користувачі обмінюються публічними ключами через сервер
2. Кожен обчислює спільний секрет самостійно
3. Спільний секрет використовується для шифрування приватних повідомлень
4. Сервер не знає спільний секрет і не може дешифрувати повідомлення
5. Інші користувачі не бачать приватні повідомлення

Це забезпечує безпеку приватного спілкування між користувачами в багатокористувацькому чаті.

