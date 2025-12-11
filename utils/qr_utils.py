import qrcode
import secrets
import os
import cv2

def generate_qr(data_str: str, folder: str) -> str:
    """
    Generate a large, high-quality QR that can hold big RSA-wrapped tokens.
    """
    os.makedirs(folder, exist_ok=True)
    filename = secrets.token_hex(8) + ".png"
    path = os.path.join(folder, filename)

    # Create high capacity QR
    qr = qrcode.QRCode(
        version=None,  # auto select version
        error_correction=qrcode.constants.ERROR_CORRECT_H,  # highest correction
        box_size=12,   # large pixels (sharp)
        border=4
    )

    # Force ISO-8859-1 encoding for safe binary characters
    qr.add_data(data_str.encode('utf-8').decode('latin-1'))
    qr.make(fit=True)

    img = qr.make_image(fill_color="black", back_color="white")
    img.save(path)

    # Validate readability right after generation (optional)
    try:
        _ = decode_qr_from_image(path)
    except Exception:
        print(f"[WARN] Generated QR unreadable: {path}")

    return filename


def decode_qr_from_image(image_path: str) -> str:
    """
    Decode a QR code from image file path using OpenCV QRCodeDetector.
    Returns the decoded string, or raises ValueError if unreadable.
    """
    detector = cv2.QRCodeDetector()
    img = cv2.imread(image_path)

    if img is None:
        raise FileNotFoundError(f"Image not found: {image_path}")

    data, pts, _ = detector.detectAndDecode(img)

    if not data:
        raise ValueError("No QR found or unreadable")

    return data.strip()
