# ПР3-4. Симетрична, асиметрична та гібридна криптографія

Python 3.10+. Підготовка й перевірка:

    python -m pip install -r requirements.txt
    python -m unittest -v

AES-GCM або AES-CBC/HMAC з окремими ключами. `python lab_aes.py rotate` створює або ротує ключ у сховищі, `python lab_aes.py --mode cbc seal input.txt output.aes` шифрує файл, `python lab_aes.py open output.aes restored.txt` розшифровує його. Сховище зашифроване AES-GCM, ключ сховища отримано PBKDF2 із випадковою сіллю. Старі ключі потрібні для читання старих файлів.

    python asymmetric.py generate 3072 private.pem public.pem
    python asymmetric.py sign private.pem input.txt signature.bin
    python asymmetric.py verify public.pem input.txt signature.bin
    python asymmetric.py seal public.pem input.txt hybrid.json
    python asymmetric.py open private.pem hybrid.json restored.txt
    python asymmetric.py rsa-seal public.pem short.txt rsa.bin
    python asymmetric.py rsa-open private.pem rsa.bin short-restored.txt
    python asymmetric.py bench
    python bench_aes.py

Приватний PKCS#8 PEM зашифрований, відкритий PEM є публічним і не потребує конфіденційності; порівнюйте його відбиток незалежним каналом. RSA-OAEP обгортає випадковий ключ для AES-GCM. RSA-PSS і ECDSA підписують вміст; ECC-команди generate/sign/verify підтримують p256 і p384. Гібридне шифрування не підтверджує особу відправника без підпису. Для ротації створюйте нову пару в нових файлах. Журнал events.log не містить ключів чи вмісту. Реальні вимірювання збережені у двох файлах *-results.json.

Для прямого RSA-OAEP short.txt має містити не більше ніж 190 байтів з RSA-2048 або 318 байтів з RSA-3072. Для більших файлів використовуйте гібридну схему.
