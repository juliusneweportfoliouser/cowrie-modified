from base64 import b64decode
from time import sleep, perf_counter
from twisted.python import log

import requests
from requests.auth import HTTPBasicAuth

from cowrie.core.config import CowrieConfig
from cowrie.performanceeval.logperformance import log_http_performance

def generate_canarytoken(token_type: str) -> tuple:
    """
    Function to generate a Canarytoken via the generation service.
    When the Canarytoken generation service responds with an HTTP 501 error, there are
    two more attempts, with a delay of 1s. If this fails, an error will be written
    to Cowrie's log and no new session will be created.
    """
    canarytoken_generator_api = CowrieConfig.get('canarytoken', 'generator_api_url')
    username = CowrieConfig.get('canarytoken', 'generator_api_basicauth_username')
    password = CowrieConfig.get('canarytoken', 'generator_api_basicauth_password')

    request_url = build_token_request_url(canarytoken_generator_api, 'Generated token', token_type)
    creds=HTTPBasicAuth(username, password)
    response = None

    for retry in range(0,3):

        try:
            _t0 = perf_counter()
            response = requests.post(request_url, auth=creds)
            log_http_performance(token_type, response.status_code, (perf_counter() - _t0) * 1000, retry)
        except requests.RequestException as e:
            log.msg(  # Writing an entry to the log.json file.
                eventid="cowrie.error.tokenpool_fatal_other",
                format=f"Error code when retrieving {token_type} tokens: {e}"
            )
            raise RuntimeError(f"Couldn't generate Canarytokens due to non-501 error: {e}")


        if response.status_code == 501:  # If the Token buffer is empty, continue to next attempt
            if retry < 2:
                log.msg(  # Writing an entry to the log.json file.
                    eventid="cowrie.error.tokenpool",
                    format="Error downloading new Token (501)"
                )
                sleep(1)
                continue
            else:
                log.msg(  # Writing an entry to the log.json file.
                    eventid="cowrie.error.tokenpool_fatal_empty",
                    format=f"Out of retries for generating {token_type} tokens"
                )
                response.raise_for_status()

        elif response.status_code >= 400:
            log.msg(  # Writing an entry to the log.json file.
                eventid="cowrie.error.tokenpool_fatal_other",
                format=f"Error code when retrieving {token_type} tokens: {response.status_code}"
            )
            response.raise_for_status()
        else:  # Successful generation of Canarytoken
            break


    response_data = response.json()["generated_response"]
    token_id = response_data["token_id"]
    auth_token = response_data["auth_token"]
    token = response_data["token"]

    if token_type == 'Word':
        token = b64decode(token)
    elif token_type == "Kubeconfig":
        token = b64decode(token)
    
    elif isinstance(token, str):
        token = token.encode('utf-8')  # Turn to bytes, important for file write later.
    return (token_id, auth_token, token)

    
def build_token_request_url(api_url: str, memo: str, token_type: str) -> str:
    """
    Simple helper function to generate the URL to create the Canarytoken.
    """
    return f"{api_url}/{token_type}?memo={memo}"
