import requests

BASE_URL = "https://preview.owasp-juice.shop"
SESSION_COOKIE_NAME = "sessionid"  # Replace with actual cookie name if needed

def test_session_fixation():
    session = requests.Session()
    # Log in first time
    session.post(f"{BASE_URL}/rest/user/login", json={"email":"test@site.com", "password":"YourPass"})
    session_key_1 = session.cookies.get(SESSION_COOKIE_NAME)
    
    # Log out
    session.get(f"{BASE_URL}/rest/user/logout")

    # Log in again
    session.post(f"{BASE_URL}/rest/user/login", json={"email":"test@site.com", "password":"YourPass"})
    session_key_2 = session.cookies.get(SESSION_COOKIE_NAME)
    
    if session_key_1 == session_key_2:
        print("Session token did NOT change after logout/login: Vulnerable")
    else:
        print("Session token changed after logout/login: Safe")

def test_weak_password_policy():
    session = requests.Session()
    # Try to change password to a weak one
    weak_passwords = ["12345", "password", "abcde", "aaaaa", "qwerty"]
    for pw in weak_passwords:
        r = session.post(f"{BASE_URL}/rest/user/change-password", json={"current":"YourPass", "new":pw, "repeat":pw})
        if "success" in r.text.lower() and len(pw) >= 5:
            print(f"Password '{pw}' accepted: Weak password policy (Vulnerable)")
        else:
            print(f"Password '{pw}' rejected: Safe")

def test_brute_force_protection():
    session = requests.Session()
    block_detected = False
    for i in range(15):
        r = session.post(f"{BASE_URL}/rest/user/login", json={"email":"test@site.com", "password":"wrongpass"})
        if "blocked" in r.text.lower() or "captcha" in r.text.lower():
            block_detected = True
            break
    if block_detected:
        print("Account blocked or CAPTCHA detected after brute-force: Safe")
    else:
        print("No block/CAPTCHA after repeated failed logins: Vulnerable")

# Run the tests
test_session_fixation()
test_weak_password_policy()
test_brute_force_protection()
