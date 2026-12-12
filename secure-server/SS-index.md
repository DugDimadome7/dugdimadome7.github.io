# Summary
---------
*Secure Python Server Project*

*This project is the beginning of building a secure server in Python. The goal is to create a server that can safely handle connections, protect sensitive information, and provide a foundation for adding authentication, encryption, logging, and other security features.*

*The project will start with a basic Python server and gradually introduce security measures such as encrypted HTTPS connections, secure authentication, input validation, error handling, access controls, and logging. Each feature will be added and tested individually to better understand how secure server software is designed and maintained.*

*The overall objective is to learn how the different components of a secure server work together while following good security practices throughout development.*

*Each component of the programme will be divided into different sections showcasing how each segment of the code works to show my understanding and allow you to understand my workings.*

*For now the building roadmap should look like this: Basic TCP server -> HTTP server -> HTTPS -> authentication -> sessions -> permissions -> rate limiting -> logging -> intrusion detection -> security tests.*

*The full programme will be linked at the end once finished, with my full permission to break it as you so desire.*

----------------------------
## Setting up the TCP server
----------------------------
*The first stage of this project focuses on building the foundation of a secure server by developing a custom TCP server using Python sockets. The server is responsible for creating and managing network connections, listening for incoming client requests, receiving transmitted data, and handling communication between connected systems. This stage focuses on understanding how servers operate at a lower level before introducing higher-level protocols and security mechanisms.*

*Key concepts explored in this stage include:*
- Creating TCP socket connections using Python
- Binding servers to specific IP addresses and ports
- Listening for and accepting client connections
- Receiving and processing incoming data
- Managing message boundaries using buffering
- Handling client disconnections safely

*A key challenge with raw TCP communication is that data is sent as a continuous stream rather than individual messages. The server therefore implements a basic buffer system to reconstruct complete messages and process them correctly.*

*This server will act as the base architecture for future development, where additional security features will be introduced, including:*
- HTTP request handling
- HTTPS encryption
- Authentication systems
- Session management
- Access control
- Rate limiting
- Security logging
- Vulnerability testing

```
import socket as soc

buffer = ""

server = soc.socket(soc.AF_INET, soc.SOCK_STREAM)
server.bind(("127.0.0.1", 8000))

server.listen(5)

while True:
    client, addr = server.accept()
    while True:
        client_msg = client.recv(1024)
        if not client_msg:
            break

        buffer += client_msg.decode()
        messages = buffer.split("\n")

        for message in messages[:-1]:
            print(message)
        buffer = messages[-1]

    client.send("Hello from e".encode())
    client.close()
```

*The client component is responsible for establishing communication with the server and transmitting data across a TCP connection. Using Python sockets, the client creates a connection to the server, accepts user input, formats the data into network-ready messages, and sends the information across the established connection.*

*This stage focuses on understanding the client-side processes involved in network communication, including:*
- Establishing TCP connections
- Communicating with remote services
- Encoding and transmitting data
- Handling message formatting
- Receiving server responses
- Closing connections correctly

*Because TCP operates as a continuous data stream, the client also ensures messages are correctly separated before being transmitted. This provides a foundation for later improvements involving structured communication protocols and secure data exchange.*

*Future development of the client will include implementing additional security features such as:*
- Encrypted communication
- Secure authentication
- Session handling
- Input validation
- Error handling
- Secure request management

*By developing both the server and client independently, this project provides a better understanding of how real-world networked applications communicate and where security weaknesses can occur.*

```
import socket

client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
client.connect(("127.0.0.1", 8000))

messages = input("Enter some crap this a test: ")

for message in messages:
    if not message.endswith("\n"):
        message += "\n"

    client.send(message.encode())

print(client.recv(1024).decode())

client.close()
```

## Setting up HTTP

---

*The second stage of this project focuses on developing a basic HTTP server on top of the TCP server created in the previous stage. Rather than relying on a high-level web framework, the server manually receives and interprets HTTP requests to better understand how HTTP operates over an underlying TCP connection.*

*The server has now been developed to recognise the structure of an HTTP request and separate the request into its main components. Incoming TCP data is stored in a byte buffer so that requests can be correctly reconstructed when the data arrives across multiple TCP packets.*

*The current server is responsible for:*

* Receiving HTTP requests over a TCP connection
* Maintaining a byte buffer for incoming network data
* Detecting the end of the HTTP header section using `\r\n\r\n`
* Separating the HTTP headers from the request body
* Decoding the header section for processing
* Separating the request line into the HTTP method, path, and version
* Extracting individual HTTP headers
* Identifying the `Content-Length` header when present
* Determining how much of the request body has already been received
* Continuing to receive data until the expected request body length has been reached
* Storing the completed request in a structured dictionary for easier processing

*A key part of this stage was understanding that TCP does not preserve HTTP message boundaries. A single HTTP request may therefore be received across multiple calls to `recv()`, while a single call may also contain both the HTTP headers and part or all of the request body. The server therefore uses a buffer and `Content-Length` to determine when the complete request has been received.*

*The completed request is stored using a structured format containing the request line, headers, and body. This provides a foundation for later stages where the server will need to inspect requests, validate incoming information, and make security decisions.*

### HTTP Server

*The HTTP server builds directly on the TCP server from the previous stage. The main difference is that incoming data is no longer treated as arbitrary messages. Instead, the server follows the structure defined by HTTP and interprets the different sections of the request.*

*The request line is separated into three components: the HTTP method, the requested path, and the HTTP version. The remaining header lines are then processed into a dictionary, allowing individual values such as `Host`, `Content-Type`, and `Content-Length` to be accessed directly.*

*When a request contains a body, the server uses the `Content-Length` header to determine how many bytes are expected. Any body data that has already arrived with the initial headers is retained, and additional calls to `recv()` are made when necessary until the expected amount of data has been received.*

*The resulting information is then stored in `request_data`, which provides a structured representation of the HTTP request and makes the information easier to work with in later stages of the project.*

```python
import socket as soc

server = soc.socket(soc.AF_INET, soc.SOCK_STREAM)
server.bind(("127.0.0.1", 8000))
server.listen(5)

while True:
    client, addr = server.accept()

    buffer = b""

    while b"\r\n\r\n" not in buffer:
        client_msg = client.recv(1024)

        if not client_msg:
            break

        print(f"Receiving data from {addr}:\n")
        buffer += client_msg

    header_section, body = buffer.split(b"\r\n\r\n", 1)

    messages = header_section.decode().split("\r\n")

    method, path, version = messages[0].split(" ")

    headers = {}

    for line in messages[1:]:
        key, value = line.split(":", 1)
        headers[key] = value.strip()

    content_len = int(headers.get("Content-Length", 0))

    while len(body) < content_len:
        body_data = client.recv(1024)

        if not body_data:
            break

        body += body_data

    request_data = {
        "method": method,
        "path": path,
        "version": version,
        "headers": headers,
        "body": body.decode()
    }

    print("Request Line:")
    for key, value in request_data.items():
        if key == "headers" or key == "body":
            continue
        print(f"{key}: {value}")

    print("\nHeaders:")
    for key, value in request_data["headers"].items():
        print(f"{key}: {value}")

    print(f"\nBody:\n{body.decode()}")

    client.send("Hello from e".encode())
    client.close()
```

### HTTP Client

*The client has been updated to generate and send properly structured HTTP requests to the server. Unlike the original TCP testing client, the current client sends a complete HTTP request containing a request line, headers, the required HTTP line endings, and, where necessary, a request body.*

*The client is mainly used as a testing tool for the HTTP server, allowing different request methods, paths, headers, and bodies to be sent and used to verify that the server correctly interprets the incoming data.*

```python
import socket
import ssl
import subprocess
import os
from urllib.parse import urlencode

client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
client.connect(("127.0.0.1", 443))

CA_direct = subprocess.check_output(["mkcert", "-CAROOT"])
CA_direct = CA_direct.decode().strip()
CA_path = os.path.join (CA_direct, "rootCA.pem")

context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
context.load_verify_locations(cafile=CA_path)
client = context.wrap_socket(client, server_hostname="localhost")

while True:
    username = input("Username (blank to quit): ")
    password = input("Password: ")

    if not username:
        break

    body = urlencode({"username": username, "password": password})

    message = (
        "POST /login HTTP/1.1\r\n"
        "Host: localhost\r\n"
        "Content-Type: application/x-www-form-urlencoded\r\n"
        f"Content-Length: {len(body)}\r\n"
        "\r\n"
        f"{body}"
    )
    client.send(message.encode())

    print(client.recv(1024).decode())

client.close()
```

*At this stage, the project has progressed from basic TCP communication to manually handling the structure of HTTP requests. The next stage will build on this foundation by introducing HTTPS and encrypted communication.*

---

----------------------------
## Setting up HTTPS
----------------------------
*The third stage of this project protects the HTTP server with HTTPS. HTTPS is ordinary HTTP sent through a TLS connection, which encrypts the data travelling between the client and the server. The request format from the previous stage stays the same, but the server now loads a certificate and private key and wraps each client connection before reading any data.*

*The certificate is created locally using mkcert. The client is told to trust the mkcert root certificate and checks that the server's certificate is valid for `localhost`.*

*Alongside HTTPS, this update adds the first versions of several later stages of the roadmap:*
- Password hashing using Argon2
- Login with randomly generated session IDs sent as a cookie
- Role based permissions for `/login`, `/profile` and `/admin`
- Account lockouts after repeated failed logins (5 minutes, then an hour, a day and finally permanent)
- Status codes for successful, refused and unsupported requests
- Handling several requests on one connection
- Logging each request to `file.log`
- Error handling, so a bad connection does not stop the server

### HTTPS Server

*The server builds on the HTTP server from the previous stage. After reading a request, it checks the session cookie, then either processes a login or checks whether the user's role allows access to the requested path. It then sends a response and records the request in the log, including the username that was logged in or attempted.*

```python
import socket as soc
import ssl
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
from urllib.parse import parse_qs
import secrets
import time

server = soc.socket(soc.AF_INET, soc.SOCK_STREAM)
server.bind(("127.0.0.1", 443))
server.listen(5)

context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.load_cert_chain("localhost.pem", "localhost-key.pem")

paths = {"/login":["public", "user", "administrator"], "/admin": ["administrator"], "/profile":["user", "administrator"]}

hasher = PasswordHasher()

users = {"admin": hasher.hash("admin")}

sessions = {}
role = {"admin":"administrator"}

usr_lockout = {}

def login(body):
    global usr_lockout

    form_data = parse_qs(body)

    login_u = form_data.get("username", [""])[0]
    login_p = form_data.get("password", [""])[0]


    if login_u in usr_lockout and usr_lockout[login_u][0] in [3, 6, 9, 12]:
        result = failed_login(login_u)

        if result is not None:
            return result

    try:
        if login_u in users:
            hasher.verify(users[login_u], login_p)

            session_id = secrets.token_urlsafe(32)
            sessions[session_id] = login_u
            print("Login successful.\n")

            if login_u not in usr_lockout:
                usr_lockout[login_u] = [0, None]
            else:
                usr_lockout[login_u] = [0, None]

            return "200 OK", b"Login successful.", session_id

        else:
            return failed_login(login_u)

    except VerifyMismatchError:
        return failed_login(login_u)


def failed_login(username):

    if username not in usr_lockout:
        usr_lockout[username] = [0, None]
        usr_lockout[username][0] += 1
        print("Verification failed.")
        return "401 UNAUTHORIZED", b"VERIFICATION FAILED.", None

    elif username in usr_lockout and usr_lockout[username][0] not in [3, 6, 9, 12]:
        usr_lockout[username][0] += 1
        print("Verification failed.")
        return "401 UNAUTHORIZED", b"VERIFICATION FAILED.", None

    if usr_lockout[username][0] in [3, 6, 9] and usr_lockout[username][1] is None:
        lockout_start = time.time()
        usr_lockout[username][1] = lockout_start

    match usr_lockout[username][0]:
        case 3:
            if usr_lockout[username][1] is not None:
                current_time = time.time()

                if current_time - usr_lockout[username][1] <= 300:
                    print(f"Account locked for {300 - (current_time - usr_lockout[username][1])} seconds."
                          f"Next failed attempt will be an hour.\n")
                    return "429 TOO MANY REQUESTS", b"ACCOUNT LOCKED FOR 5 MINUTES, TRY AGAIN LATER.", None

                else:
                    usr_lockout[username][1] = None
                    usr_lockout[username][0] += 1
                    print("Account unlocked, 3 attempts remain before account is locked for an hour.\n")
                    return None

        case 6:
            if usr_lockout[username][1] is not None:
                current_time = time.time()

                if current_time - usr_lockout[username][1] <= 3600:
                    print(f"Account locked for {3600 - (current_time - usr_lockout[username][1])} seconds."
                          f"Next failed attempt will be a day.\n")
                    return "429 TOO MANY REQUESTS", b"ACCOUNT LOCKED FOR AN HOUR, TRY AGAIN LATER.", None

                else:
                    usr_lockout[username][1]=None
                    usr_lockout[username][0] += 1
                    print("Account unlocked, 3 attempts remain before account is locked for a day.\n")
                    return None

        case 9:
            if usr_lockout[username][1] is not None:
                current_time = time.time()

                if current_time - usr_lockout[username][1] <= 86400:
                    print(f"Account locked for {86400 - (current_time - usr_lockout[username][1])} seconds."
                          f"Next failed attempt will be a day")
                    return "429 TOO MANY REQUESTS", b"ACCOUNT LOCKED FOR A DAY, TRY AGAIN LATER.", None

                else:
                    usr_lockout[username][1]=None
                    usr_lockout[username][0] += 1
                    print("Account unlocked, 3 attempts remain before account is locked until administrator"
                          " is contacted.\n")
                    return None


        case 12:
            print(f"Account locked. No further attempts available. Contact administrators for help.")
            return "429 TOO MANY REQUESTS", b"ACCOUNT PERMANENTLY SUSPENDED, CONTACT ADMINISTRATIVE TEAM.", None

    if usr_lockout[username][0] >= 12:
        print("Account locked. No further attempts available. Contact administrators for help.")
        return "429 TOO MANY REQUESTS", b"ACCOUNT PERMANENTLY SUSPENDED, CONTACT ADMINISTRATIVE TEAM.", None
    return None


def permissions(path, username):

    if path not in paths:
        return "404 NOT FOUND", b"ERROR 404, PAGE NOT FOUND."

    if username is None:
        return "401 UNAUTHORIZED", b"AUTHENTICATION REQUIRED."

    if username not in role:
        return "403 FORBIDDEN", b"ERROR 403, PERMISSION DENIED."

    req_role = paths[path]

    if role[username] in req_role:
        return "200 OK", b"PAGE ACCESSED."

    return "403 FORBIDDEN", b"ERROR 403, PERMISSION DENIED."


while True:
    client, addr = server.accept()

    try:
        client = context.wrap_socket(client, server_side=True)

        while True:
            time_log = time.time()



            buffer = b""

            while b"\r\n\r\n" not in buffer:
                client_msg = client.recv(1024)

                if not client_msg:
                    break

                print(f"Receiving data from {addr}:\n")
                buffer += client_msg

            if b"\r\n\r\n" not in buffer:
                break

            if not buffer:
                break

            header_section, body = buffer.split(b"\r\n\r\n", 1)

            messages = header_section.decode().split("\r\n")

            method, path, version = messages[0].split(" ")

            headers = {}

            for line in messages[1:]:
                key, value = line.split(":", 1)
                headers[key] = value.strip()

            content_len = int(headers.get("Content-Length", 0))

            while len(body) < content_len:
                body_data = client.recv(1024)

                if not body_data:
                    break

                body += body_data

            request_data = {
                "method": method,
                "path": path,
                "version": version,
                "headers": headers,
                "body": body.decode()
            }

            print(f"#Request Line: \n{messages[0]}")

            print("\n#Headers:")
            for key, value in request_data["headers"].items():
                print(f"{key}: {value}")

            print(f"\nBody:\n{body.decode()}")

            status_code = "404 NOT FOUND"
            response_body = b"ERROR 404, PAGE NOT FOUND."
            session_id = None

            cookie_get = headers.get("Cookie", "")
            cookie = cookie_get.removeprefix("session_id=")
            username = None

            if cookie in sessions:
                username = sessions[cookie]

            match (request_data["method"]):
                case "GET":
                    status_code, response_body = permissions(request_data["path"], username)

                case "POST":

                    if request_data["path"] == "/login":
                        content_type = headers.get("Content-Type", "")

                        if "application/x-www-form-urlencoded" in content_type:
                            status_code, response_body, session_id = login(request_data["body"])

                        else:
                            status_code = "415 UNSUPPORTED MEDIA TYPE"
                            response_body = b"UNSUPPORTED MEDIA TYPE."

                    else:
                        status_code, response_body = permissions(request_data["path"], username)

                case _:
                    status_code = "405 METHOD NOT ALLOWED"
                    response_body = b"METHOD NOT ALLOWED"

            resp_cont_len = len(response_body)

            if session_id is not None:
                client.send(f"{version} {status_code}\r\n"
                            f"Set-Cookie: session_id={session_id}\r\n"
                            f"Content-Type: text/plain\r\n"
                            f"Content-Length: {resp_cont_len}\r\n"
                            f"\r\n".encode() + response_body)

            else:
                client.send(f"{version} {status_code}\r\n"
                            f"Content-Type: text/plain\r\n"
                            f"Content-Length: {resp_cont_len}\r\n"
                            f"\r\n".encode() + response_body)

            Suc_login = False
            Failed_login = False
            Account_locked = False
            Perma_lock = False
            Access = False

            log_user = username
            if method == "POST" and path == "/login":
                log_user = parse_qs(body.decode()).get("username", [""])[0]

            if b"Login successful." in response_body:
                Suc_login = True
                Failed_login = False
            elif b"VERIFICATION FAILED." in response_body:
                Failed_login = True
                Suc_login = False

            if log_user in usr_lockout and usr_lockout[log_user][1] is not None:
                Account_locked = True

            if log_user in usr_lockout and usr_lockout[log_user][0] >= 12:
                Perma_lock = True

            if "200 OK" in status_code:
                Access = True

            if request_data["path"] == "":
                request_data["path"] = "Path not defined. Connection potentially interrupted."

            if request_data["method"] == "":
                request_data["method"] = "Method not defined. Connection potentially interrupted."

            with open("file.log", "a") as f:
                f.write(f"Time of connection: {time_log}.\n"
                        f"Client address: {addr}\n"
                        f"Client username: {log_user!r}\n"
                        f"HTTP method: {request_data['method']}\n"
                        f"Requested path: {request_data['path']}\n"
                        f"Successful login: {Suc_login}\n"
                        f"Login failed: {Failed_login}\n"
                        f"Account locked: {Account_locked}\n"
                        f"Permanently locked: {Perma_lock}\n"
                        f"Access granted: {Access}\n"
                        f"")

    except Exception as e:
        print(f"Error from {addr}: {e}")

    finally:
        client.close()
```

### HTTPS Client

*The client now connects on port `443` and verifies the server before sending anything. It sends a single login request and prints the response.*

```python
import socket
import ssl
import subprocess
import os

client = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
client.connect(("127.0.0.1", 443))

CA_direct = subprocess.check_output(["mkcert", "-CAROOT"])
CA_direct = CA_direct.decode().strip()
CA_path = os.path.join (CA_direct, "rootCA.pem")

context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
context.load_verify_locations(cafile=CA_path)
client = context.wrap_socket(client, server_hostname="localhost")

message = (
    "POST /login HTTP/1.1\r\n"
    "Host: localhost\r\n"
    "Content-Type: application/x-www-form-urlencoded\r\n"
    "Content-Length: 29\r\n"
    "\r\n"
    "username=admin&password=admin"
)
client.send(message.encode())

print(client.recv(1024).decode())

client.close()
```

----------------------------
## How to run the HTTPS server
----------------------------
*To run the project:*

1. *Install mkcert through cmd line (if on windows), then run `mkcert -install`.*

2. *In the same folder as the server in cmd line, run `mkcert -cert-file localhost.pem -key-file localhost-key.pem localhost 127.0.0.1`.*

3. *Install the password library with `pip install argon2-cffi`.*

4. *Run the server program and leave it running.*

5. *Run the client program separately. It will connect to `127.0.0.1` on port `443` and log in.*

*The `admin` / `admin` account is only for local testing. The certificate and private key files are created on each device.*
