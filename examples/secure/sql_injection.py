import sqlite3

cursor = sqlite3.connect(':memory:').cursor()
username = input('Username: ')
cursor.execute('SELECT * FROM users WHERE username = ?', (username,))
