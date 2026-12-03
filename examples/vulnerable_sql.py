
import sqlite3

connection = sqlite3.connect(":memory:")
cursor = connection.cursor()

username = input("Enter username: ")

query = "SELECT * FROM users WHERE username = '" + username + "'"

cursor.execute(query)
