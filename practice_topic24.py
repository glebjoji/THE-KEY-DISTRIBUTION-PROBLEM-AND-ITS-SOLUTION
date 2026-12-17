import argparse
import math
import string

RU = "абвгдеёжзийклмнопрстуфхцчшщъыьэюя"
ALPHABET = " " + string.ascii_letters + RU + RU.upper() + string.digits + string.punctuation[:-2]
CODES = {char: index for index, char in enumerate(ALPHABET)}
MIN_KNAPSACK_BASE = 2
MAX_KNAPSACK_BASE = 34


def is_prime(number):
    return number >= 2 and all(number % d for d in range(2, math.isqrt(number) + 1))


def diffie_hellman(p, g, a, b):
    if not 3 <= p <= 10007 or not is_prime(p):
        raise ValueError("p должно быть простым числом от 3 до 10007.")
    if not 1 < g < p or len({pow(g, i, p) for i in range(1, p)}) != p - 1:
        raise ValueError("g должно порождать все ненулевые остатки по модулю p.")
    if not (1 <= a <= p - 2 and 1 <= b <= p - 2):
        raise ValueError("Показатели a и b должны лежать в диапазоне от 1 до p − 2.")

    public_a, public_b = pow(g, a, p), pow(g, b, p)
    secret_a, secret_b = pow(public_b, a, p), pow(public_a, b, p)
    return public_a, public_b, secret_a, secret_b


def dh_log(p, g, a, b):
    public_a, public_b, secret_a, secret_b = diffie_hellman(p, g, a, b)
    return "\n".join([
        f"Поле GF({p}), порядок группы GF({p})* = {p - 1}",
        f"Проверка пройдена: g = {g} порождает GF({p})*.",
        f"Секретные показатели для демонстрации: a = {a}, b = {b}.",
        f"Алиса вычисляет A = {g}^{a} mod {p} = {public_a}.",
        f"Боб вычисляет B = {g}^{b} mod {p} = {public_b}.",
        f"Открытый канал: p = {p}, g = {g}, A = {public_a}, B = {public_b}.",
        f"Алиса: K_A = {public_b}^{a} mod {p} = {secret_a}.",
        f"Боб:   K_B = {public_a}^{b} mod {p} = {secret_b}.",
        f"Проверка совпадения: K_A = K_B = {secret_a}.",
    ])


def digits(number, p, length):
    result = []
    for _ in range(length):
        number, digit = divmod(number, p)
        result.append(digit)
    return result


def additive_keys(p, length):
    weights = [(p + 1) ** i for i in range(length)]
    modulus = (p - 1) * sum(weights) + 1
    multiplier = next(i for i in range(2, modulus) if math.gcd(i, modulus) == 1)
    inverse = pow(multiplier, -1, modulus)
    public = [multiplier * weight % modulus for weight in weights]
    return weights, modulus, multiplier, inverse, public


def multiplicative_weights(length):
    weights = []
    product = 1
    for _ in range(length):
        weight = product + 1
        weights.append(weight)
        product *= weight
    return weights


def knapsack(text, p, mode):
    if not MIN_KNAPSACK_BASE <= p <= MAX_KNAPSACK_BASE:
        raise ValueError(f"Введите целое основание p от {MIN_KNAPSACK_BASE} до {MAX_KNAPSACK_BASE}.")
    if not text:
        raise ValueError("Введите сообщение.")
    for char in text:
        if char not in CODES:
            raise ValueError(f"Символ {char!r} отсутствует в алфавите.")
    length, capacity = 1, p
    while capacity < len(ALPHABET):
        length += 1
        capacity *= p

    log = [f"Алфавит: {len(ALPHABET)} символов. Основание p = {p}, длина n = {length}."]
    additive = mode == "add"
    if additive:
        weights, modulus, multiplier, inverse, public = additive_keys(p, length)
        log += [f"Секретный вектор W = {weights}", f"M = {modulus}, r = {multiplier}, r⁻¹ = {inverse}",
                f"Открытый вектор U = {public}",
                f"Максимальная секретная сумма = {(p - 1) * sum(weights)} < {modulus}."]
    else:
        weights = multiplicative_weights(length)
        log.append(f"Вектор попарно взаимно простых компонентов B = {weights}.")

    ciphertexts, restored = [], []
    for char in text:
        code = CODES[char]
        coefficients = digits(code, p, length)
        if additive:
            terms = [digit * weight for digit, weight in zip(coefficients, public)]
            ciphertext = sum(terms) % modulus
            remainder = ciphertext * inverse % modulus
            log.append(f"{char!r} → {code} → {coefficients}. C = {terms}, сумма mod M = {ciphertext}.")
            log.append(f"После умножения на r⁻¹: S = {remainder}.")
        else:
            terms = [weight ** digit for digit, weight in zip(coefficients, weights)]
            ciphertext = math.prod(terms)
            remainder = ciphertext
            log.append(f"{char!r} → {code} → {coefficients}. Множители {terms}, C = {ciphertext}.")

        recovered = [0] * length
        for i in range(length - 1, -1, -1):
            if additive:
                recovered[i], remainder = divmod(remainder, weights[i])
            else:
                while remainder % weights[i] == 0 and recovered[i] < p - 1:
                    remainder //= weights[i]
                    recovered[i] += 1
            log.append(f"  Вес {weights[i]}: разряд {recovered[i]}, остаток {remainder}.")

        expected = 0 if additive else 1
        number = sum(digit * p ** i for i, digit in enumerate(recovered))
        if remainder != expected or any(digit >= p for digit in recovered) or number >= len(ALPHABET):
            raise ValueError("Шифртекст не соответствует символу выбранного алфавита.")
        ciphertexts.append(ciphertext)
        restored.append(ALPHABET[number])
        log.append(f"Восстановлено: {recovered} → {number} → {ALPHABET[number]!r}.")

    decoded = "".join(restored)
    log += [f"Шифртекст: {ciphertexts}", f"Расшифрованный текст: {decoded}", f"Совпадение: {decoded == text}"]
    return decoded, "\n".join(log)


def self_test():
    assert len(ALPHABET) == len(set(ALPHABET)) == 159
    assert diffie_hellman(23, 5, 6, 15) == (8, 19, 2, 2)
    assert diffie_hellman(13, 2, 5, 7) == (6, 11, 7, 7)
    for params in [(21, 5, 6, 15), (23, 4, 6, 15), (23, 5, 0, 15)]:
        try:
            diffie_hellman(*params)
        except ValueError:
            continue
        raise AssertionError(f"Недопустимые параметры приняты: {params}")
    modes = ("add", "mul")
    bases = range(MIN_KNAPSACK_BASE, MAX_KNAPSACK_BASE + 1)
    for mode in modes:
        for p in bases:
            decoded, _ = knapsack(ALPHABET, p, mode)
            assert decoded == ALPHABET
    checks = len(ALPHABET) * len(bases) * len(modes)
    print("OK: 2 обмена Диффи — Хеллмана, 3 проверки ошибок, "
          f"{checks} посимвольных проверки рюкзачных преобразований.")


def gui():
    import tkinter as tk
    from tkinter import ttk
    from tkinter.scrolledtext import ScrolledText

    root = tk.Tk()
    root.title("Теория и практика передачи и защиты информации — тема № 24")
    root.geometry("950x640")
    tabs = ttk.Notebook(root)
    tabs.pack(fill="both", expand=True, padx=12, pady=12)

    def tab(title, fields, calculate):
        frame = ttk.Frame(tabs, padding=12)
        tabs.add(frame, text=title)
        entries = []
        for row, (label, default) in enumerate(fields):
            ttk.Label(frame, text=label).grid(row=row, column=0, sticky="w", pady=3)
            entry = ttk.Entry(frame, width=35)
            entry.insert(0, default)
            entry.grid(row=row, column=1, sticky="ew", padx=8)
            entries.append(entry)

        button_row = len(fields)
        output = ScrolledText(frame, wrap="word", font=("Consolas", 11))
        output.grid(row=button_row + 1, column=0, columnspan=2, sticky="nsew", pady=(8, 0))
        frame.columnconfigure(1, weight=1)
        frame.rowconfigure(button_row + 1, weight=1)

        def show():
            output.delete("1.0", "end")
            try:
                result = calculate(*(entry.get() for entry in entries))
            except ValueError as error:
                result = f"Ошибка ввода: {error}"
            output.insert("1.0", result)

        ttk.Button(frame, text="Выполнить", command=show).grid(row=button_row, column=0, sticky="w")
        ttk.Button(frame, text="Очистить журнал", command=lambda: output.delete("1.0", "end")).grid(
            row=button_row, column=1, sticky="w", padx=8
        )

    tab("Согласование ключа", [("Простой модуль p", "23"), ("Образующий g", "5"),
        ("Секрет Алисы a", "6"), ("Секрет Боба b", "15")], lambda *values: dh_log(*map(int, values)))
    tab("Аддитивный рюкзак", [("Порог p", "34"), ("Сообщение", "АБ")],
        lambda p, message: knapsack(message, int(p), "add")[1])
    tab("Мультипликативный ранец", [("Порог p", "34"), ("Сообщение", "АБ")],
        lambda p, message: knapsack(message, int(p), "mul")[1])
    root.mainloop()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Учебные задачи Осипяна. Запуск GUI или проверок с --self-test.")
    parser.add_argument("--self-test", action="store_true", help="выполнить автоматические проверки")
    args = parser.parse_args()
    if args.self_test:
        self_test()
    else:
        gui()
