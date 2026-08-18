import ast
import html
import os
import time
from urllib.parse import urlparse

import requests
from django.contrib.auth import authenticate, login
from django.http import JsonResponse
from django.shortcuts import redirect
from django.views.decorators.csrf import csrf_exempt

from introduction.playground.A6.utility import check_vuln
from introduction.playground.A9.main import Log
from introduction.playground.ssrf import main

from .utility import *
from .views import authentication_decorator


def _resolve_under(base_dir, *relative_parts):
    """Resolve relative_parts under base_dir, rejecting any escape from base_dir."""
    base_dir = os.path.realpath(base_dir)
    candidate = os.path.realpath(os.path.join(base_dir, *relative_parts))
    if os.path.commonpath([base_dir, candidate]) != base_dir:
        raise ValueError("resolved path escapes the allowed directory")
    return candidate


def _escape_html(value):
    return html.escape(value)


ALLOWED_SSRF_TEST_INPUTS = {"blog1", "blog2", "blog3", "blog4"}


def _validate_ssrf_inputs(test_bench):
    if not set(test_bench).issubset(ALLOWED_SSRF_TEST_INPUTS):
        raise ValueError("unrecognized ssrf test input")
    return test_bench


ALLOWED_TARGET_URL_HOST = "127.0.0.1:8000"


def _assert_allowed_target(url):
    parsed = urlparse(url)
    if parsed.scheme != "http" or parsed.netloc != ALLOWED_TARGET_URL_HOST:
        raise ValueError("target host is not allowlisted")
    return url


ALLOWED_CHECK_VULN_IMPORTS = {"requests"}
FORBIDDEN_CHECK_VULN_NAMES = {
    "os", "sys", "subprocess", "shutil", "socket", "importlib",
    "eval", "exec", "compile", "__import__", "open", "input",
    "getattr", "setattr", "delattr", "globals", "locals", "vars",
}


def _validate_check_vuln_source(code):
    """Only allow a narrow, inspectable subset of Python for the submitted check_vuln body."""
    try:
        tree = ast.parse(code or "")
    except SyntaxError:
        raise ValueError("submitted code is not valid Python")

    has_check_vuln = False
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name.split(".")[0] not in ALLOWED_CHECK_VULN_IMPORTS:
                    raise ValueError(f"import of '{alias.name}' is not allowed")
        elif isinstance(node, ast.ImportFrom):
            module = (node.module or "").split(".")[0]
            if module not in ALLOWED_CHECK_VULN_IMPORTS:
                raise ValueError(f"import from '{node.module}' is not allowed")
        elif isinstance(node, ast.Name) and node.id in FORBIDDEN_CHECK_VULN_NAMES:
            raise ValueError(f"use of '{node.id}' is not allowed")
        elif isinstance(node, ast.Attribute) and node.attr in FORBIDDEN_CHECK_VULN_NAMES:
            raise ValueError(f"use of '{node.attr}' is not allowed")
        elif isinstance(node, ast.FunctionDef) and node.name == "check_vuln":
            has_check_vuln = True

    if not has_check_vuln:
        raise ValueError("submitted code must define a 'check_vuln' function")
    return code


# steps -->
# 1. covert input code to corrosponding code and write in file
# 2. extract inputs form 2nd code
# 3. Run the code
# 4. get the result
@csrf_exempt
def ssrf_code_checker(request):
    if request.user.is_authenticated:
        if request.method == 'POST':
            python_code = request.POST['python_code']
            html_code = request.POST['html_code']
            if not (ssrf_code_converter(python_code)):
                return JsonResponse({"status": "error", "message": "Invalid code"})
            extracted_inputs = ssrf_html_input_extractor(html_code)

            if (len(extracted_inputs) >4):
                return JsonResponse({'message':'too many inputs in Html\n Try again'},status = 400)
            try:
                validated_inputs = _validate_ssrf_inputs(extracted_inputs)
            except ValueError:
                return JsonResponse({'message':'Unrecognized input value in Html\n Try again'},status = 400)
            secret_probe_inputs = ['secret.txt']
            correct_output1 = [{"blog": "blog1-passed"}, {"blog": "blog2-passed"}, {"blog": "blog3-passed"}, {"blog": "blog4-passed"}]
            outputs = []
            for validated_input in validated_inputs:
                outputs.append(main.ssrf_lab(validated_input))
            if outputs == correct_output1:
                outputs = []
            else:
                return JsonResponse({'message':'Testbench failed, Code is not working\n Try again'},status = 200)

            correct_output2 = [{"blog": "No blog found"}]
            for secret_probe_input in secret_probe_inputs:
                outputs.append(main.ssrf_lab(secret_probe_input))
            if outputs == correct_output2:
                return JsonResponse({'message':'Congratulation, you have written a secure code.', 'passed':1}, status = 200)

            return JsonResponse({'message':'Test bench passed but the code is not secure'}, status = 200,safe = False)
        else:
            return JsonResponse({'message':'method not allowed'},status = 405)
    else:
        return JsonResponse({'message':'UnAuthenticated User'},status = 401)

# Insufficient Logging & Monitoring


@csrf_exempt
# @authentication_decorator
def log_function_checker(request):
    if request.method == 'POST':
        csrf_token = request.POST.get("csrfmiddlewaretoken")
        log_code = request.POST.get('log_code')
        api_code = request.POST.get('api_code')
        try:
            dirname = os.path.dirname(__file__)
            log_filename = _resolve_under(dirname, "playground", "A9", "main.py")
            api_filename = _resolve_under(dirname, "playground", "A9", "api.py")
            url = _assert_allowed_target("http://127.0.0.1:8000/2021/discussion/A9/target")
        except ValueError:
            return JsonResponse({"message": "invalid request"},status = 400)
        f = open(log_filename,"w")
        f.write(log_code)
        f.close()
        f = open(api_filename,"w")
        f.write(api_code)
        f.close()
        # Clearing the log file before starting the test
        f = open('test.log', 'w')
        f.write("")
        f.close()
        payload={'csrfmiddlewaretoken': csrf_token }
        requests.request("GET", url)
        requests.request("POST", url)
        requests.request("PATCH", url, data=payload)
        requests.request("DELETE", url)
        f = open('test.log', 'r')
        lines = f.readlines()
        f.close()
        escaped_lines = []
        for line in lines:
            escaped_lines.append(_escape_html(line))
        return JsonResponse({"message":"success", "logs": escaped_lines},status = 200)
    else:
        return JsonResponse({"message":"method not allowed"},status = 405)

#a7 codechecking api
@csrf_exempt
def A7_disscussion_api(request):
    if request.method != 'POST':
        return JsonResponse({"message":"method not allowed"},status = 405)

    try:
        code = request.POST.get('code')
    except:
        return JsonResponse({"message":"missing code"},status = 400)

    search_snipet = "AF_session_id.objects.get(sesssion_id = cookie).delete()"
    search_snipet2 = "AF_session_id.objects.get(sesssion_id=cookie).delete()"

    if (search_snipet in code) or (search_snipet2 in code):
        return JsonResponse({"message":"success"},status = 200)

    return JsonResponse({"message":"failure"},status = 400)

def _escape_vuln_entry(entry):
    escaped_entry = {}
    for key, val in entry.items():
        escaped_entry[key] = _escape_html(str(val))
    return escaped_entry


#a6 codechecking api
@csrf_exempt
def A6_disscussion_api(request):
    test_bench = ["Pillow==8.0.0","PyJWT==2.4.0","requests==2.28.0","Django==4.0.4"]

    try:
        result = check_vuln(test_bench)
        print(int(len(result)))
        if result:
            escaped_result = []
            for vuln_group in result:
                escaped_group = []
                for entry in vuln_group:
                    escaped_group.append(_escape_vuln_entry(entry))
                escaped_result.append(escaped_group)
            return JsonResponse({"message":"success","vulns":escaped_result},status = 200)
        return JsonResponse({"message":"failure"},status = 400)
    except Exception as e:
        return JsonResponse({"message":"failure"},status = 400)

@csrf_exempt
def A6_disscussion_api_2(request):
    if request.method != 'POST':
        return JsonResponse({"message":"method not allowed"},status = 405)
    try:
        code = request.POST.get('code')
        safe_code = _validate_check_vuln_source(code)
        dirname = os.path.dirname(__file__)
        filename = _resolve_under(dirname, "playground", "A6", "utility.py")
        f = open(filename,"w")
        f.write(safe_code)
        f.close()
    except Exception:
        return JsonResponse({"message":"missing code"},status = 400)
    return JsonResponse({"message":"success"},status = 200)
