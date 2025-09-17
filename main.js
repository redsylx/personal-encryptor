const crypto = require('crypto');

// Algoritma yang digunakan
const algorithm = 'aes-256-cbc';

/**
 * Mengenkripsi sebuah string menggunakan AES-256-CBC.
 * @param {string} text - String yang akan dienkripsi.
 * @param {string} salt - String yang digunakan sebagai salt untuk menghasilkan kunci.
 * @returns {string} - String terenkripsi dalam format hex, digabung dengan IV.
 */
function encrypt(text, salt) {
    // 1. Membuat kunci (key) dari salt menggunakan scrypt
    // scrypt lebih aman daripada metode derivasi kunci lainnya seperti pbkdf2
    const key = crypto.scryptSync(salt, 'a-fixed-salt-for-scrypt', 32);

    // 2. Membuat Initialization Vector (IV) yang acak
    const iv = crypto.randomBytes(16);

    // 3. Membuat cipher object dengan kunci dan IV
    const cipher = crypto.createCipheriv(algorithm, key, iv);

    // 4. Mengenkripsi teks
    let encrypted = cipher.update(text, 'utf8', 'hex');
    encrypted += cipher.final('hex');

    // 5. Menggabungkan IV (dalam hex) dengan teks terenkripsi, dipisahkan oleh ':'
    // Ini penting agar saat dekripsi kita tahu IV mana yang digunakan.
    return iv.toString('hex') + ':' + encrypted;
}

/**
 * Mendekripsi sebuah string yang dienkripsi dengan fungsi di atas.
 * @param {string} encryptedText - String terenkripsi (hasil dari fungsi encrypt).
 * @param {string} salt - String salt yang sama dengan yang digunakan saat enkripsi.
 * @returns {string} - String asli yang sudah didekripsi.
 */
function decrypt(encryptedText, salt) {
    // 1. Memisahkan IV dan teks terenkripsi
    const parts = encryptedText.split(':');
    if (parts.length !== 2) {
        throw new Error('Format teks terenkripsi tidak valid.');
    }

    // Konversi IV dari hex kembali ke buffer
    const iv = Buffer.from(parts[0], 'hex');
    const encrypted = parts[1];

    // 2. Membuat kunci (key) dari salt yang sama
    const key = crypto.scryptSync(salt, 'a-fixed-salt-for-scrypt', 32);

    // 3. Membuat decipher object dengan kunci dan IV yang sama
    const decipher = crypto.createDecipheriv(algorithm, key, iv);

    // 4. Mendekripsi teks
    let decrypted = decipher.update(encrypted, 'hex', 'utf8');
    decrypted += decipher.final('utf8');

    return decrypted;
}

// --- Contoh Penggunaan ---

const originalText = 'Ini adalah pesan rahasia! 🤫';
const mySalt = 'super-secret-salt-123';

// Enkripsi
const encryptedData = encrypt(originalText, mySalt);
console.log('Teks Terenkripsi:', encryptedData);

// Dekripsi
try {
    const decryptedData = decrypt(encryptedData, mySalt);
    console.log('Teks Terdekripsi:', decryptedData);
} catch (error) {
    console.error('Gagal mendekripsi:', error.message);
}