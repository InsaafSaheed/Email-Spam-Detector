from flask import Flask, render_template, request, redirect, url_for
import sqlite3
import bcrypt
import csv
import hashlib
import string
import pandas as pd

app = Flask(__name__)

def encrypt_password(password):
    df = pd.read_csv('encryption_mapping.csv')
    encrypted_password = ''
    for char in password:
        row = df.loc[df['USER TYPE'] == char.upper()]
        if len(row) == 0:
            encrypted_password += char
            continue
        converted_char = row.iloc[0]['SYSTEM CONVERT']
        encrypted_password += converted_char
    return encrypted_password

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/create_account', methods=['GET', 'POST'])
def create_account():
    if request.method == 'POST':
        email = request.form['email']
        password = request.form['password']
        encrypted_password = encrypt_password(password)
        conn = sqlite3.connect('users.db')
        c = conn.cursor()
        c.execute('''CREATE TABLE IF NOT EXISTS users (user_id INTEGER PRIMARY KEY AUTOINCREMENT, email_id TEXT UNIQUE, password TEXT)''')
        c.execute('''INSERT INTO users (email_id, password) VALUES (?, ?)''', (email, encrypted_password))
        conn.commit()
        c.close()
        return redirect(url_for('login'))
    return render_template('create_account.html')

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        email = request.form['email']
        password = request.form['password']
        conn = sqlite3.connect('users.db')
        c = conn.cursor()
        c.execute('''SELECT user_id, email_id, password FROM users WHERE email_id = ?''', (email,))
        row = c.fetchone()
        if row is not None:
            user_id, email_id, encrypted_password = row
            if encrypt_password(password) == encrypted_password:
                return redirect(url_for('send_email', user_id=user_id))
        return render_template('login.html', error=True)
    return render_template('login.html', error=False)

@app.route('/send_email/<int:user_id>', methods=['GET', 'POST'])
def send_email(user_id):
    if request.method == 'POST':
        message = request.form['message']
        conn = sqlite3.connect('users.db')
        c = conn.cursor()
        c.execute('''CREATE TABLE IF NOT EXISTS messages (mssg_id INTEGER PRIMARY KEY AUTOINCREMENT, user_id INTEGER, mssg TEXT)''')
        c.execute('''INSERT INTO messages (user_id, mssg) VALUES (?, ?)''', (user_id, message))
        conn.commit()
        c.close()
        return render_template('send_email.html', message_sent=True)
    return render_template('send_email.html', message_sent=False)

if __name__ == '__main__':
    app.run(debug=True)
