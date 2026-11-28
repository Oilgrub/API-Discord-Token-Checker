import httpx, threading, os, json, random, base64, datetime, time
from colorama import Fore
from pathlib import Path
from math import *
import ctypes
import sys
import requests
import binascii
import platform
import subprocess
import json as jsond
from uuid import uuid4

class api:
    name = ownerid = secret = version = "1.0"

    def __init__(self, name, ownerid, secret, version):
        self.name = name

        self.ownerid = ownerid

        self.secret = secret

        self.version = version

    sessionid = enckey = ""

    def init(self):

        init_iv = SHA256.new(str(uuid4())[:8].encode()).hexdigest()

        self.enckey = SHA256.new(str(uuid4())[:8].encode()).hexdigest()

        post_data = {
            "type": binascii.hexlify(("init").encode()),
            "ver": encryption.encrypt(self.version, self.secret, init_iv),
            "enckey": encryption.encrypt(self.enckey, self.secret, init_iv),
            "name": binascii.hexlify(self.name.encode()),
            "ownerid": binascii.hexlify(self.ownerid.encode()),
            "init_iv": init_iv,
        }

        response = self.__do_request(post_data)

        if response == "KeyAuth_Invalid":
            print("The application doesn't exist")
            sys.exit()

        response = encryption.decrypt(response, self.secret, init_iv)
        json = jsond.loads(response)

        if not json["success"]:
            print(json["message"])
            sys.exit()

        self.sessionid = json["sessionid"]

    def license(self, key, hwid=None):
        if hwid is None:
            hwid = others.get_hwid()

        init_iv = SHA256.new(str(uuid4())[:8].encode()).hexdigest()

        post_data = {
            "type": binascii.hexlify(("license").encode()),
            "key": encryption.encrypt(key, self.enckey, init_iv),
            "hwid": encryption.encrypt(hwid, self.enckey, init_iv),
            "sessionid": binascii.hexlify(self.sessionid.encode()),
            "name": binascii.hexlify(self.name.encode()),
            "ownerid": binascii.hexlify(self.ownerid.encode()),
            "init_iv": init_iv,
        }

        response = self.__do_request(post_data)
        response = encryption.decrypt(response, self.enckey, init_iv)

        json = jsond.loads(response)

        if json["success"]:
            self.__load_user_data(json["info"])
        else:
            print(json["message"])
            time.sleep(5)
            sys.exit()

    def var(self, name):

        init_iv = SHA256.new(str(uuid4())[:8].encode()).hexdigest()

        post_data = {
            "type": binascii.hexlify(("var").encode()),
            "varid": encryption.encrypt(name, self.enckey, init_iv),
            "sessionid": binascii.hexlify(self.sessionid.encode()),
            "name": binascii.hexlify(self.name.encode()),
            "ownerid": binascii.hexlify(self.ownerid.encode()),
            "init_iv": init_iv,
        }

        response = self.__do_request(post_data)

        response = encryption.decrypt(response, self.enckey, init_iv)

        json = jsond.loads(response)

        if json["success"]:
            return json["message"]
        else:
            print(json["message"])
            time.sleep(5)
            sys.exit()

    def file(self, fileid):

        init_iv = SHA256.new(str(uuid4())[:8].encode()).hexdigest()

        post_data = {
            "type": binascii.hexlify(("file").encode()),
            "fileid": encryption.encrypt(fileid, self.enckey, init_iv),
            "sessionid": binascii.hexlify(self.sessionid.encode()),
            "name": binascii.hexlify(self.name.encode()),
            "ownerid": binascii.hexlify(self.ownerid.encode()),
            "init_iv": init_iv,
        }

        response = self.__do_request(post_data)

        response = encryption.decrypt(response, self.enckey, init_iv)

        json = jsond.loads(response)

        if not json["success"]:
            print(json["message"])
            time.sleep(5)
            sys.exit()
        return binascii.unhexlify(json["contents"])

    def webhook(self, webid, param):

        init_iv = SHA256.new(str(uuid4())[:8].encode()).hexdigest()

        post_data = {
            "type": binascii.hexlify(("webhook").encode()),
            "webid": encryption.encrypt(webid, self.enckey, init_iv),
            "params": encryption.encrypt(param, self.enckey, init_iv),
            "sessionid": binascii.hexlify(self.sessionid.encode()),
            "name": binascii.hexlify(self.name.encode()),
            "ownerid": binascii.hexlify(self.ownerid.encode()),
            "init_iv": init_iv,
        }

        response = self.__do_request(post_data)

        response = encryption.decrypt(response, self.enckey, init_iv)
        json = jsond.loads(response)

        if json["success"]:
            return json["message"]
        else:
            print(json["message"])
            time.sleep(5)
            sys.exit()

    def log(self, message):

        init_iv = SHA256.new(str(uuid4())[:8].encode()).hexdigest()

        post_data = {
            "type": binascii.hexlify(("log").encode()),
            "pcuser": encryption.encrypt(os.getenv("username"), self.enckey, init_iv),
            "message": encryption.encrypt(message, self.enckey, init_iv),
            "sessionid": binascii.hexlify(self.sessionid.encode()),
            "name": binascii.hexlify(self.name.encode()),
            "ownerid": binascii.hexlify(self.ownerid.encode()),
            "init_iv": init_iv,
        }

        self.__do_request(post_data)

    def __do_request(self, post_data):

        rq_out = requests.post("https://keyauth.win/api/1.0/", data=post_data)

        return rq_out.text
    class user_data_class:
        username = ip = hwid = expires = createdate = lastlogin = ""

    user_data = user_data_class()

    def __load_user_data(self, data):
        self.user_data.username = data["username"]
        self.user_data.ip = data["ip"]
        self.user_data.hwid = data["hwid"]
        self.user_data.expires = data["subscriptions"][0]["expiry"]
        self.user_data.createdate = data["createdate"]
        self.user_data.lastlogin = data["lastlogin"]


class others:
    @staticmethod
    def get_hwid():
        if platform.system() != "Windows":
            return subprocess.Popen(
                "hal-get-property --udi /org/freedesktop/Hal/devices/computer --key system.hardware.uuid".split()
            )

        cmd = subprocess.Popen(
            "wmic useraccount where name='%username%' get sid",
            stdout=subprocess.PIPE,
            shell=True,
        )

        (suppost_sid, error) = cmd.communicate()

        suppost_sid = suppost_sid.split(b"\n")[1].strip()

        return suppost_sid.decode()


class encryption:
    @staticmethod
    def encrypt_string(plain_text, key, iv):
        plain_text = pad(plain_text, 16)

        aes_instance = AES.new(key, AES.MODE_CBC, iv)

        raw_out = aes_instance.encrypt(plain_text)

        return binascii.hexlify(raw_out)

    @staticmethod
    def decrypt_string(cipher_text, key, iv):
        cipher_text = binascii.unhexlify(cipher_text)

        aes_instance = AES.new(key, AES.MODE_CBC, iv)

        cipher_text = aes_instance.decrypt(cipher_text)

        return unpad(cipher_text, 16)

    @staticmethod
    def encrypt(message, enc_key, iv):
        try:
            _key = SHA256.new(enc_key.encode()).hexdigest()[:32]

            _iv = SHA256.new(iv.encode()).hexdigest()[:16]

            return encryption.encrypt_string(
                message.encode(), _key.encode(), _iv.encode()
            ).decode()
        except:
            print(
                "Invalid Application Information. Long text is secret short text is ownerid. Name is supposed to be app name not username"
            )
            time.sleep(5)
            sys.exit()

    @staticmethod
    def decrypt(message, enc_key, iv):
        try:
            _key = SHA256.new(enc_key.encode()).hexdigest()[:32]

            _iv = SHA256.new(iv.encode()).hexdigest()[:16]

            return encryption.decrypt_string(
                message.encode(), _key.encode(), _iv.encode()
            ).decode()
        except:
            print(
                "Invalid Application Information. Long text is secret short text is ownerid. Name is supposed to be app name not username"
            )
            time.sleep(5)
            sys.exit()

keyauthapp = api(
    name = "DarkBoosts Token Checker",
    ownerid = "Lkc1XzW0UI",
    secret = "85061835665292cf9c33e008418895749d3eb1c1b24323a7ed6acea0c67210bd",
    version = "1.0",
)

#keyauthapp.init()

config = json.load(open("config.json", encoding="utf-8"))

#keyauthapp.license(config["license"])
    
l = {
    "threads": 50,
    "thread_wait_time": 1,
    "proxyless": False,
    "1m_tokens_threshold": 5,
    "3m_tokens_threshold": 10,
    "clear_output_files": True,
}

if not os.path.exists("config.json"):
    json_object = json.dumps(l, indent=4)
    with open("config.json", "w") as outfile:
        outfile.write(json_object)

def cls():
    os.system('cls' if os.name=='nt' else 'clear')
    
cls()

def timestamp():
    timestamp = f"{Fore.RESET}{Fore.LIGHTBLACK_EX}{datetime.datetime.now().strftime('%H:%M:%S')}{Fore.RESET}"
    return timestamp
 
 
def sprint(message, type:bool): #prints 
    if type == True:
        print(f"{timestamp()} {Fore.LIGHTGREEN_EX}{message}{Fore.RESET}")
    if type == False:
        print(f"{timestamp()} {Fore.LIGHTRED_EX}{message}{Fore.RESET}")
        
def checkEmpty(filename): #checks if the file passed is empty or not
    mypath = Path(filename)
 
    if mypath.stat().st_size == 0:
        return True
    else:
        return False
 
def write(content:str, filename: str):
    open(filename, "a").write(f"{content}\n")
    
    
def get_all_tokens(filename:str): #returns all tokens in a file as token from email:password:token
    all_tokens = []
    for j in open(filename, "r").read().splitlines():
        if ":" in j:
            j = j.split(":")[2]
            all_tokens.append(j)
        else:
            all_tokens.append(j)
 
    return all_tokens


def getproxy():
    if config['proxyless'] == False:
        proxy = random.choice(open("input/proxies.txt", "r").read().splitlines())
        return {'http://': f'http://{proxy}', 'https://': f'http://{proxy}'}
    else:
        pass


class data:
    other = 0; valid = 0; valid_lst = []; one_month_tokens = 0; invalid = 0; used = 0; locked = 0; no_nitro = 0; three_month_tokens = 0; checked = 0; sorted = 0
    
    
def update_console():
    if os.name == "nt":
        ctypes.windll.kernel32.SetConsoleTitleW(f"DarkBoosts | discord.gg/darkboosts| Nitro Token Checker")
    else:
        pass
    
    
    
def get_super_properties():
    properties = '''{"os":"Windows","browser":"Chrome","device":"","system_locale":"en-GB","browser_user_agent":"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/95.0.4638.54 Safari/537.36","browser_version":"95.0.4638.54","os_version":"10","referrer":"","referring_domain":"","referrer_current":"","referring_domain_current":"","release_channel":"stable","client_build_number":102113,"client_event_source":null}'''
    properties = base64.b64encode(properties.encode()).decode()
    return properties


def get_fingerprint(s):
    try:
        fingerprint = s.get(f"https://discord.com/api/v9/experiments", timeout=5).json()["fingerprint"]
        return fingerprint
    except Exception as e:
        return "Error"


def get_cookies(s, url):
    try:
        cookieinfo = s.get(url, timeout=5).cookies
        dcf = str(cookieinfo).split('__dcfduid=')[1].split(' ')[0]
        sdc = str(cookieinfo).split('__sdcfduid=')[1].split(' ')[0]
        return dcf, sdc
    except:
        return "", ""
    
    
def get_headers(token):
    while True:
        proxy = getproxy()
        s = httpx.Client(proxies=proxy)
        dcf, sdc = get_cookies(s, "https://discord.com/")
        fingerprint = get_fingerprint(s)
        if fingerprint != "Error":
            break
    super_properties = get_super_properties()
    headers = {
        'authority': 'discord.com',
        'method': 'POST',
        'path': '/api/v9/users/@me/channels',
        'scheme': 'https',
        'accept': '*/*',
        'accept-encoding': 'gzip, deflate',
        'accept-language': 'en-US',
        'authorization': token,
        'cookie': f'__dcfduid={dcf}; __sdcfduid={sdc}',
        'origin': 'https://discord.com',
        'sec-ch-ua': '"Google Chrome";v="95", "Chromium";v="95", ";Not A Brand";v="99"',
        'sec-ch-ua-mobile': '?0',
        'sec-ch-ua-platform': '"Windows"',
        'sec-fetch-dest': 'empty',
        'sec-fetch-mode': 'cors',
        'sec-fetch-site': 'same-origin',
        'user-agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/95.0.4638.54 Safari/537.36',
        'x-debug-options': 'bugReporterEnabled',
        'x-fingerprint': fingerprint,
        'x-super-properties': super_properties,
    }
    return s, headers


def validate_token(s, headers):
    try:
        check = s.get(f"https://discord.com/api/v9/users/@me", headers=headers)
        if check.status_code == 200:
            profile_name = check.json()["username"]
            profile_discrim = check.json()["discriminator"]
            profile_of_user = f"{profile_name}#{profile_discrim}"
            return profile_of_user
        else:
            return False
    except Exception as e:
        validate_token(s, headers)
    
def get_full_token(token:str):
    filename = "input/tokens.txt"
    all_tokens = get_all_tokens(filename)
    all_tokens_full = open(filename, "r").read().splitlines()
    index = all_tokens.index(token)
    return all_tokens_full[index]


def checktoken(token):
    try:
        s, headers = get_headers(token)
        profile = validate_token(s, headers)

        if profile != False:

            boost_data = s.get(f"https://discord.com/api/v9/users/@me/guilds/premium/subscription-slots", headers={'Authorization': token})
            if boost_data.status_code == 403:
                sprint(f"err: lock {Fore.LIGHTBLUE_EX}token={Fore.WHITE}{token[:30]}", False)
                data.locked += 1; data.checked += 1
                token = get_full_token(token)
                write(token, "output/locked.txt")
                return False
                

            if len(boost_data.json()) != 0 and boost_data.status_code == 200 or boost_data.status_code == 201:
                if boost_data.json()[0]['cooldown_ends_at'] != None:
                    sprint(f"err: used {Fore.LIGHTBLUE_EX}token={Fore.WHITE}{token[:30]}", False)
                    data.used += 1; data.checked += 1
                    token = get_full_token(token)
                    write(token, "output/used.txt")
                    return False


            if len(boost_data.json()) == 0 and boost_data.status_code == 200 or boost_data.status_code == 201:
                sprint(f"err: no nitro{Fore.LIGHTBLUE_EX}token={Fore.WHITE} {token[:30]}...", False)
                data.no_nitro += 1; data.checked += 1
                token = get_full_token(token)
                write(token, "output/no_nitro.txt")
                return False

            else:
                if len(boost_data.json()) != 0 and boost_data.status_code == 200 or boost_data.status_code == 201:
                    if boost_data.json()[0]['cooldown_ends_at'] == None:
                        sprint(f"success: working {Fore.LIGHTBLUE_EX}token={Fore.WHITE}{token[:30]}...", True)
                        data.valid_lst.append(token)
                        data.valid += 1; data.checked += 1
                        token = get_full_token(token)
                        write(token, "output/valid.txt")
                        return True
                        
        else:
            sprint(f"error: invalid {Fore.LIGHTBLUE_EX}token={Fore.WHITE}{token[:30]}...", False)
            data.invalid += 1; data.checked += 1
            token = get_full_token(token)
            write(token, "output/invalid.txt")
            return False
            
    except Exception as e:
        print(e)
        checktoken(token)
        
        
def sorter(token):
    try:
        s, headers = get_headers(token)
        nitro_data = s.get(f"https://discord.com/api/v9/users/@me/billing/subscriptions", headers={'Authorization': token})
        if nitro_data.status_code in [200, 201]:
            
            end = datetime.datetime.strptime(nitro_data.json()[0]['current_period_end'],'%Y-%m-%dT%H:%M:%S.%f%z')
            current = datetime.datetime.now(datetime.timezone.utc)
            left = end - current
            left = str(left)
            days_left = left.split("days")[0]
            days_left = int(days_left)
            if days_left <= 30:
                if days_left >= 30-config['1m_tokens_threshold']:
                    xs = "*"*(len(token) - 30)
                    sprint(f"{Fore.LIGHTBLUE_EX}token={Fore.WHITE}{token[:30]} | {days_left} days left", True)
                    data.one_month_tokens += 1
                    data.sorted += 1
                    token = get_full_token(token)
                    write(token, "output/sorted/valid_1m_tokens.txt")
                elif days_left < 30-config['1m_tokens_threshold']:
                    xs = "*"*(len(token) - 30)
                    sprint(f"{Fore.LIGHTBLUE_EX}token={Fore.WHITE}{token[:30]} | {days_left} days left", False)
                    data.other += 1
                    data.sorted += 1
                    token = get_full_token(token)
                    write(f"{token}, expires = {days_left} days", "output/sorted/other.txt")
            elif days_left <= 90:
                if days_left >= 90-config['3m_tokens_threshold']:
                    xs = "*"*(len(token) - 30)
                    sprint(f"{Fore.LIGHTBLUE_EX}token={Fore.WHITE}{token[:30]} | {days_left} days left", True)
                    data.three_month_tokens += 1
                    data.sorted += 1
                    token = get_full_token(token)
                    write(token, "output/sorted/valid_3m_tokens.txt")
                elif days_left < 90-config['3m_tokens_threshold']:
                    xs = "*"*(len(token) - 30)
                    sprint(f"{Fore.LIGHTBLUE_EX}token={Fore.WHITE}{token[:30]}... | {days_left} days left", False)
                    data.other += 1
                    data.sorted += 1
                    token = get_full_token(token)
                    write(f"{Fore.LIGHTBLUE_EX}token={Fore.WHITE}{token[:30]}, expires = {days_left} days", "output/sorted/other.txt")
        else:
            xs = "*"*(len(token) - 30)
            sprint(f"err: no nitro/locked/used {Fore.LIGHTBLUE_EX}token={Fore.WHITE}{token[:30]}")
    except Exception as e:
        print(e)
        sorter(token)
        
        
        
        
def clearfile(filename):
    try:
        open(filename, "w").write("")
    except Exception as e:
        pass
    
    
def removeDuplicates(filename:str): #removes duplicates from a file
    all_tokens = open(filename, "r").read().splitlines()
    without_duplicates = []
    for i in all_tokens:
        if i not in without_duplicates:
            without_duplicates.append(i)
    open(filename, "w").write("")
    for line in without_duplicates:
        open(filename, "a").write(f"{line}\n")
    return len(without_duplicates)
        
if __name__ == '__main__':
    
    if os.path.exists("input/") == False:
        os.mkdir("input/")
        open("input/tokens.txt", "w").write("")
        open("input/proxies.txt", "w").write("")
    if os.path.exists("output/") == False:
        os.mkdir("output/")
        os.mkdir("output/sorted/")
        
    cls()
    update_console()
    print()
    if checkEmpty("input/tokens.txt"):
        sprint("No tokens to check. Input some tokens in input/tokens.txt to start checking tokens.", False)
        quit()
        
    original_len = len(get_all_tokens("input/tokens.txt"))
    new_len = removeDuplicates("input/tokens.txt")
    duplicates_removed = original_len - new_len
    if duplicates_removed > 0:
        sprint(f"Removed {duplicates_removed} duplicates in input/tokens.txt", True)
        print()
        
    if config['clear_output_files']:
        clearfile("output/invalid.txt")
        clearfile("output/locked.txt")
        clearfile("output/used.txt")
        clearfile("output/no_nitro.txt")
        clearfile("output/valid.txt")
        clearfile("output/sorted/other.txt")
        clearfile("output/sorted/valid_1m_tokens.txt")
        clearfile("output/sorted/valid_3m_tokens.txt")
    
    tokens = get_all_tokens("input/tokens.txt")
    tokens_thread = []
    
    for i in range(trunc(len(tokens)/config['threads'])):
        hm = []
        for i in range(config['threads']):
            hm.append(tokens[0])
            tokens.pop(0)
        tokens_thread.append(hm)
    tokens_thread.append(tokens)
    
    sprint("Checking Tokens", True)
    for l in tokens_thread:
        threads = []
        numTokens = len(l)
        for i in range(numTokens):
            token = l[i]
            t = threading.Thread(target=checktoken, args=(token, ))
            t.daemon = True
            threads.append(t)
        for i in range(numTokens):
            threads[i].start()
        for i in range(numTokens):
            threads[i].join()

        time.sleep(config['thread_wait_time'])
        
    #cls()
    print()
    if len(data.valid_lst) != 0:
        sprint("Sorting Tokens", True)
        working_thread = []
        working_tokens = data.valid_lst
        for i in range(trunc(len(working_tokens)/config['threads'])):
            hm = []
            for i in range(config['threads']):
                hm.append(working_tokens[0])
                working_tokens.pop(0)
            working_thread.append(hm)

        working_thread.append(working_tokens)

        for l in working_thread:
            threads = []
            numTokens = len(l)
            for i in range(numTokens):
                token = l[i]
                t = threading.Thread(target=sorter, args=(token, ))
                t.daemon = True
                threads.append(t)
            for i in range(numTokens):
                threads[i].start()
            for i in range(numTokens):
                threads[i].join()

            time.sleep(config['thread_wait_time'])
    else:
        sprint("No valid tokens to sort.", False)
    
    print()
    sprint(f"-> Checked: {data.checked}", True)
    sprint(f"-> Valid: {data.valid}", True)
    sprint(f"-> Used: {data.used}", False)
    sprint(f"-> No Nitro: {data.no_nitro}", False)
    sprint(f"-> Locked: {data.locked}", False)
    sprint(f"-> Invalid: {data.invalid}", False)
    print()
    sprint(f"-> Sorted: {data.sorted}", True)
    sprint(f"-> 1 Month Nitro Tokens: {data.one_month_tokens}", True)
    sprint(f"-> 3 Months Nitro Tokens: {data.three_month_tokens}", True)
    sprint(f"-> Other Nitro Tokens: {data.other}", False)
    
        
    print()
    input()
    quit()