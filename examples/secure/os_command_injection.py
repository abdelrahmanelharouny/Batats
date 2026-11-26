import subprocess

host = input('Host: ')
subprocess.run(['ping', host], shell=False, check=True)
