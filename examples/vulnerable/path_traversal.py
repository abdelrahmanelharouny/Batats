from pathlib import Path

filename = input('File name: ')
open(filename).read()
Path(input('Another file: ')).read_text()
