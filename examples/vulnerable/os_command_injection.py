import os
import subprocess

host = input('Host: ')
os.system('ping ' + host)
subprocess.run(f'ping {host}', shell=True)
