import os
import json
import concurrent.futures
from time import time, perf_counter

from twisted.python import log

from cowrie.core.config import CowrieConfig
from cowrie.canarytoken.canarytokenclient import generate_canarytoken
from cowrie.performanceeval.logperformance import log_cache_miss, log_cache_hit

def all_relevant_tokens_created(session_directory: str, mode: str, 
                                location_token_mapping: dict) -> bool:
    """
    Helper function to find out if new Canarytokens need to be created.
    This is due to the fact that avatar.first_time() doesn't work for users
    defined in /etc/passwd.
    """
    if mode == "per_ip":
        for key, value in location_token_mapping.items():
            token_file_name = os.path.basename(value)
            if not os.path.exists(f"{session_directory}/{token_file_name}"):
                return False
    elif mode == "everytime":
        # In everytime mode, always generate new Canarytokens
        return False
    return True


def get_location_token_mapping(home_directory: str) -> dict:
    """
    Contains the paths of all the Canarytokens.
    If one were to implement more Canarytokens, they have to be added here.
    Otherwise, they wouldn't be added to the attacker's file system.
    """
    location_token_mapping = {
        'AWS': f'{home_directory}/.aws/credentials',
        'Word': f'{home_directory}/network-documentation.docx',
        'DNS': f'/etc/jumphost',
        "Kubeconfig": f'{home_directory}/.kube/config',
        'Wireguard': f'/etc/wireguard/wg0.conf'
    }
    return location_token_mapping


def add_token_mapping_to_file(token_id: str, token_auth: str, token_type: str, transport_id: str):
    """
    Add token-session mapping entry to mapping file.
    Creates mapping file if needed.
    Keep in mind the token_auth is redacted given this is PII.
    They are stored in a file on the Canarytoken server.
    """
    mapping_file_path = CowrieConfig.get('canarytoken', 'token_session_map_json')

    new_mapping = {
        'token_id': token_id,
        'token_auth': token_auth,
        'token_type': token_type,
        'session_id': transport_id,
        'time': time()
    }

    # Create the path to the logging file if it doesn't exist yet
    os.makedirs(os.path.dirname(mapping_file_path), exist_ok=True)
    
    # Open mapping file with a (allows creating file and appending data to file)
    with open(mapping_file_path, 'a') as f:
        f.write(json.dumps(new_mapping) + '\n')


def get_or_generate_tokens(ip: str, transport_id: str, home_directory: str, skip_types: list|None = None) -> dict|None:
    """
    Creates the Canarytokens or loads them from disk as necessary.
    New Canarytokens are created (threadpoool, multiple workers to reduce performance overhead) when:
    - The token_generation_mode as specified in the cowrie.cfg is everytime
    - the token_generation_mode is per_ip, but the IP address hasn't logged in yet.
    The new Canarytokens are then stored in a folder specified by token_dir in cowrie.cfg.
    The function then returns a dict like this:
            'Canarytoken Type 1': {
                'path':path_in_attacker_filesystem,
                'content':token_value,
                'path_on_server': path_on_server,
                'file_size':file_size
            },
            {..},
            'Canarytoken Type n': {
                'path':path_in_attacker_filesystem,
                'content':token_value,
                'path_on_server': path_on_server,
                'file_size':file_size
            }
    """
    _t_start = perf_counter()
    result = dict()
    mode = CowrieConfig.get('canarytoken','token_generation_mode')
    complete_location_token_mapping =get_location_token_mapping(home_directory)

    location_token_mapping = dict()
    if skip_types:
        for token_type, token_path in complete_location_token_mapping.items():
            if token_type not in skip_types:
                location_token_mapping[token_type] = token_path
    else:
        location_token_mapping = complete_location_token_mapping
    


    # Find the correct folder to put the Canarytokens based on generation mode
    canarytoken_directory = CowrieConfig.get('canarytoken', 'token_dir')
    if mode == "everytime":
        session_directory = f"{canarytoken_directory}/{transport_id}"
    elif mode == "per_ip":
        ip_as_key = ip.replace(".","_")
        session_directory = f"{canarytoken_directory}/{ip_as_key}"
    else:
        raise RuntimeError(f"Unknown Canarytoken generation mode: {mode}")

    # Attention!
    # self.avatar.first_time doesn't work here for users defined in /etc/passwd!

    # If tokens need to be created
    if not all_relevant_tokens_created(session_directory, mode, location_token_mapping):
        os.makedirs(session_directory, exist_ok=True)
        # Necessary for executor.map
        token_types = list(location_token_mapping.keys())
        token_paths = list(location_token_mapping.values())

        # Parallelized creation of Canarytokens
        try:
            # Uses approach from Katiyar (2024)
            with concurrent.futures.ThreadPoolExecutor(max_workers=5) as executor:
                executor_map = executor.map(generate_canarytoken, token_types)
                results = list(executor_map)
        except Exception as e:
            log.err(e, "Threadpool failed")
            raise RuntimeError("Canarytoken generation failed")
    
        token_type_token_mapping = dict()

        # Create token_type_token_mapping: {token_type_1:token_1, token_type_2:token_2, ...}
        counter = 0
        for i in token_types:
            token_type_token_mapping[i] = results[counter]
            counter = counter + 1
        
        for token_type, token_data in token_type_token_mapping.items():
            token_id = token_data[0]
            token_auth = token_data[1]
            token_value = token_data[2]


            path_in_attacker_filesystem = location_token_mapping[token_type]

            # The Canarytokens are stored in session_directory/filename_on_attacker_file_system
            path_on_server = f"{session_directory}/{os.path.basename(path_in_attacker_filesystem)}"

            with open(path_on_server, 'wb') as f:
                f.write(token_value)
            
            file_size = os.path.getsize(path_on_server)

            add_token_mapping_to_file(token_id, token_auth, token_type, transport_id)

            result[token_type] = {
                'path':path_in_attacker_filesystem,
                'content':token_value,
                'path_on_server':path_on_server,
                'file_size':file_size
            }

        _elapsed_ms = (perf_counter() - _t_start) * 1000
        log_cache_miss(ip, mode, token_type_token_mapping, _elapsed_ms)

    else:  # If Canarytokens don't need to be created, pull them from the server directly.
        for token_type, path_in_attacker_filesystem in location_token_mapping.items():

            # The Canarytokens are stored in session_directory/filename_on_attacker_file_system
            path_on_server = f"{session_directory}/{os.path.basename(path_in_attacker_filesystem)}"

            token_value = open(path_on_server, 'rb').read()

            file_size = os.path.getsize(path_on_server)

            result[token_type] = {
                'path':path_in_attacker_filesystem,
                'content':token_value,
                'path_on_server': path_on_server,
                'file_size':file_size
            }

        _elapsed_ms = (perf_counter() - _t_start) * 1000
        log_cache_hit(ip, mode, location_token_mapping, _elapsed_ms)

    return result

