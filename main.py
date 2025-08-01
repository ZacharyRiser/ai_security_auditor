# ============== 主机御医 v1.0 (品牌更新) ==============
import json
import paramiko
import openai
from jinja2 import Environment, FileSystemLoader
from dotenv import load_dotenv
import os
from datetime import datetime
import pytz
import subprocess
import sys

# --- 1. 初始化客户端 ---
load_dotenv()
client = openai.OpenAI(
    api_key=os.getenv("OPENAI_API_KEY"),
    base_url="https://api.siliconflow.cn",
    timeout=240.0,
)

# --- 2. 辅助函数 ---
def execute_ssh_command(hostname, port, username, password, command):
    ssh_client = paramiko.SSHClient()
    ssh_client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
    try:
        ssh_client.connect(hostname, port=port, username=username, password=password, timeout=15)
        stdin, stdout, stderr = ssh_client.exec_command(command, timeout=30)
        output_bytes = stdout.read()
        error_bytes = stderr.read()
        try: output = output_bytes.decode('utf-8').strip()
        except UnicodeDecodeError: output = output_bytes.decode('latin-1').strip()
        try: error = error_bytes.decode('utf-8').strip()
        except UnicodeDecodeError: error = error_bytes.decode('latin-1').strip()
        exit_code = stdout.channel.recv_exit_status()
        print(f"✅ [执行成功]: {command}")
        return { "command": command, "stdout": output, "stderr": error, "exitCode": exit_code }
    except Exception as e:
        print(f"❌ [执行失败]: {command}\n   错误: {str(e)}")
        return { "command": command, "stdout": "", "stderr": str(e), "exitCode": -1 }
    finally:
        if ssh_client: ssh_client.close()

# --- 3. 完整的命令集 ---
COMMANDS_TO_RUN = {
    "host_info": ["hostname", "ip -4 addr show | grep -oP 'inet \\K[\\d.]+'", "cat /etc/os-release | grep PRETTY_NAME | cut -d'=' -f2 | tr -d '\"'", "uname -r", "free -m | grep Mem | awk '{print $3}'", "free -m | grep Mem | awk '{print $2}'", "df -m / | tail -n 1 | awk '{print $3}'", "df -m / | tail -n 1 | awk '{print $2}'", "lscpu | grep 'Model name' | sed 's/Model name:[[:space:]]*//'"],
    "assets": ["rpm -qa --qf '%{NAME} %{VERSION}-%{RELEASE}\\n' | head -n 30", "ps -eo comm,user --no-headers"],
    "config": ["cat /etc/security/pwquality.conf", "grep -iE '^PermitRootLogin|^PasswordAuthentication' /etc/ssh/sshd_config", "sestatus"],
    "identity": [
        "cat /etc/passwd",
        "lastlog | grep -v 'Never logged in' | tail -n 20",
        "cat /etc/sudoers | grep -vE '^#|^$'",
        "find /home /root -name 'authorized_keys' -exec cat {} \\; 2>/dev/null"
    ],
    "network": ["ss -tlpn", "iptables -L INPUT -n -v", "cat /etc/hosts"],
    "logging": ["systemctl is-active auditd", "stat -c '%a' /var/log/messages /var/log/secure 2>/dev/null", "grep -E '^\\*\\.\\*.*@' /etc/rsyslog.conf /etc/rsyslog.d/*.conf 2>/dev/null"],
    "credentials": ["find /home/*/.ssh -name 'id_*' ! -name '*.pub' -exec stat -c '%a %n' {} \\; 2>/dev/null", "grep -r -iE 'password|passwd|secret' /etc /opt /var/www 2>/dev/null | head -n 5"],
    "forensics": ["last -n 30", "netstat -antp", "crontab -l 2>/dev/null", "cat /root/.bash_history 2>/dev/null | tail -n 50"],
    "integrity": ["rpm -V procps-ng", "rpm -V coreutils", "rpm -V openssh-server"],
    "kernel": ["sysctl net.ipv4.ip_forward", "sysctl net.ipv4.conf.all.accept_redirects", "sysctl fs.suid_dumpable"],
}

# --- 4. 核心重构：模块化的AI分析函数 ---
def call_llm_for_analysis(prompt, model="deepseek-ai/DeepSeek-V3"):
    for attempt in range(3):
        try:
            print(f"    📞 正在调用LLM (模型: {model}, 第 {attempt + 1} 次尝试)...")
            response = client.chat.completions.create(
                model=model,
                messages=[{"role": "system", "content": "你是一个精确的、只输出JSON的AI网络安全分析专家。所有描述性字段都必须使用中文回答。严格遵循输出格式。"}, {"role": "user", "content": prompt}],
                response_format={"type": "json_object"},
                temperature=0.1,
            )
            content = response.choices[0].message.content
            if content.startswith("```json"):
                content = content[7:-3].strip()
            return json.loads(content)
        except Exception as e:
            print(f"    ❌ LLM调用失败: {str(e)}")
            if attempt == 2: return None

def analyze_module_by_module(raw_data):
    print("\n🔬 开始分模块进行深度分析...")
    partial_report = {"modules": {}}

    print("  [1/9] 正在分析: 主机信息...")
    host_info_prompt = f"""
    从以下命令输出中提取信息，填充JSON对象。
    - 对于IP地址，选择第一个非'127.0.0.1'的地址。
    - 对于内存和磁盘，单位是MB，请只返回数字。
    JSON模板: {{"主机名":"","IP 地址":"","操作系统":"","内核版本":"","已用内存":0,"总内存":0,"已用磁盘空间":0,"总磁盘空间":0,"CPU":""}}
    命令输出: {json.dumps(raw_data.get('host_info', []), indent=2)}
    你的任务：严格按照模板格式，填充以上JSON对象。你的输出必须是这个填充后的JSON对象本身。
    """
    partial_report['hostInfo'] = call_llm_for_analysis(host_info_prompt)

    print("  [2/9] 正在分析: 资产清单...")
    print("    -> 步骤 1: 分析软件包...")
    software_prompt = f"""
    根据以下RPM软件包列表，生成一个JSON对象。
    - 分析每个软件，如果发现是常见的、可能存在已知漏洞的服务（如openssh, httpd, mysql等），请估算一个CVSS分数(0-10.0)，并设置risk, details, advice。否则risk为"none"。
    JSON模板: {{"software": [{{ "id": "", "name": "", "currentVersion": "", "risk": "none|low|medium|high", "cvss": 0.0, "details": "", "advice": "" }}]}}
    命令输出: {json.dumps([r for r in raw_data.get('assets', []) if 'rpm' in r['command']], indent=2)}
    你的任务：严格按照模板格式，生成包含 "software" 键的JSON对象。
    """
    software_result = call_llm_for_analysis(software_prompt)

    print("    -> 步骤 2: 分析运行中服务...")
    services_prompt = f"""
    根据以下 'ps' 命令输出的正在运行的进程列表，提取服务名和对应的运行用户，生成一个JSON对象。
    - 识别关键服务（如sshd, httpd, mysqld, crond, firewalld）并设置 "critical": true，其他为 false。
    - 合并重复的服务，只保留一个条目。
    JSON模板: {{"services": [{{ "name": "", "user": "", "status": "running", "critical": false }}]}}
    命令输出: {json.dumps([r for r in raw_data.get('assets', []) if 'ps' in r['command']], indent=2)}
    你的任务：严格按照模板格式，生成包含 "services" 键的JSON对象。
    """
    services_result = call_llm_for_analysis(services_prompt)

    assets_data = {
        "software": software_result.get('software', []) if software_result else [],
        "services": services_result.get('services', []) if services_result else []
    }
    partial_report['modules']['assets'] = assets_data

    print("  [3/9] 正在分析: 系统配置...")
    config_prompt = f"""
    根据以下命令输出和安全知识，生成一个JSON对象。
    - 计算合规项(passed)和总检查项(total)。
    - 对每个不合规项，提供详细的details和advice。
    JSON模板: {{
        "compliance": {{"passed": 0, "total": 0}},
        "policies": [{{ "id": "", "item": "", "current": "", "recommended": "", "compliant": false, "details": "", "advice": "" }}]
    }}
    安全知识: 最小密码长度应>=14; PermitRootLogin应为no; PasswordAuthentication应为no; SELinux应为Enforcing。
    命令输出: {json.dumps(raw_data.get('config', []), indent=2)}
    你的任务：你的输出必须是一个包含 "compliance" 和 "policies" 键的JSON对象。
    """
    partial_report['modules']['config'] = call_llm_for_analysis(config_prompt)

    print("  [4/9] 正在分析: 账户与权限...")
    identity_prompt = f"""
    根据以下命令输出，生成一个JSON对象。
    JSON模板: {{"users": [{{ "id": "", "name": "", "uid": 0, "gid": 0, "home": "", "shell": "", "lastLogin": "", "type": "" }}], "sudoers": "", "authorizedKeys": [{{ "id": "", "user": "root", "key": "", "risk": "low", "details": "存在SSH免密登录配置", "advice": "请确认此密钥的来源和用途是否安全。如不再需要，请及时删除。"}}]}}
    从 /etc/passwd 和 lastlog 中提取用户信息。根据uid（0为privileged）和shell（/sbin/nologin为service）判断type。
    从 sudoers 命令输出中提取sudoers内容。
    从 authorized_keys 命令输出中提取密钥，并为每个密钥添加默认的risk/details/advice。
    命令输出: {json.dumps(raw_data.get('identity', []), indent=2)}
    你的任务：生成包含 "users", "sudoers", "authorizedKeys" 三个键的JSON对象。
    """
    partial_report['modules']['identity'] = call_llm_for_analysis(identity_prompt)

    print("  [5/9] 正在分析: 网络暴露面...")
    network_prompt = f"""
    根据以下命令输出，生成一个JSON对象。
    - 对于 "openPorts"，根据端口号和服务名称评估风险。例如，对公网开放的22端口是中风险，对公网开放的数据库端口是高风险。必须提供 risk, note, advice。
    - 对于 "hostsFile"，如果发现除localhost之外的可疑条目，请在details中说明。
    JSON模板: {{
        "openPorts": [{{ "id": "", "port": "", "protocol": "", "service": "", "risk": "low|medium|high", "note": "", "advice": "" }}],
        "firewallRules": [{{ "id": "", "item": "", "current": "", "recommended": "", "compliant": false, "details": "", "advice": "" }}],
        "hostsFile": [{{ "id": "", "entry": "", "details": ""}}]
    }}
    命令输出: {json.dumps(raw_data.get('network', []), indent=2)}
    你的任务：生成包含 "openPorts", "firewallRules", "hostsFile" 三个键的JSON对象。
    """
    partial_report['modules']['network'] = call_llm_for_analysis(network_prompt)

    print("  [6/9] 正在分析: 日志与审计...")
    logging_prompt = f"""
    根据命令输出，生成一个JSON对象。
    JSON模板: {{"auditStatus": [{{ "id": "", "item": "", "status": false, "details": "", "advice": "" }}]}}
    检查项包括: "审计服务 (auditd)", "日志文件权限", "远程日志同步"。对于不合规项，提供详细的details和advice。
    命令输出: {json.dumps(raw_data.get('logging', []), indent=2)}
    你的任务：你的输出必须是一个有单一键 "auditStatus" 的JSON对象，其值为一个对象列表。
    """
    partial_report['modules']['logging'] = call_llm_for_analysis(logging_prompt)

    print("  [7/9] 正在分析: 凭证泄露...")
    credentials_prompt = f"""
    根据命令输出，生成一个JSON对象。
    - 检查SSH私钥权限是否为600，否则为高风险。
    - 检查文件中是否包含 'password', 'passwd', 'secret' 等关键字，并评估风险。
    - 必须为每个发现提供 risk, details, advice。
    JSON模板: {{"findings": [{{ "id": "", "type": "plaintext_password|improper_ssh_key_perms", "risk": "medium|high", "file": "", "snippet": "", "details": "", "advice": "" }}]}}
    命令输出: {json.dumps(raw_data.get('credentials', []), indent=2)}
    你的任务：你的输出必须是一个有单一键 "findings" 的JSON对象，其值为一个对象列表。
    """
    partial_report['modules']['credentials'] = call_llm_for_analysis(credentials_prompt)

    print("  [8/9] 正在分析: 历史痕迹...")
    forensics_prompt = f"""
    根据以下命令输出，生成一个JSON对象。
    - "nodes" 和 "links": 从 'netstat' 输出分析网络连接。创建 'self' 节点，为每个远程IP创建节点。不要包含x,y坐标。
    - "loginHistory": 从 'last' 命令提取。如果登录状态包含 "failed" 或用户为 "root" 且IP不是 "127.0.0.1" 或空，则设置 "noteworthy": true。
    - "suspiciousCommands": 从 'bash_history' 分析。查找如 'wget', 'curl' 可疑URL, 'nc -l', 'python -m SimpleHTTPServer' 等命令，并评估风险。
    - "cronJobs": 从 'crontab -l' 提取。
    JSON模板: {{
        "nodes": [{{ "id": "self", "label": "本机", "type": "self" }}, {{ "id": "ip_addr", "label": "ip_addr", "type": "server|external" }}],
        "links": [{{ "source": "self", "target": "ip_addr" }}],
        "loginHistory": [{{ "id": "", "user": "", "ip": "", "time": "", "status": "", "noteworthy": false }}],
        "suspiciousCommands": [{{ "id": "", "user": "root", "command": "", "risk": "medium|high", "details": "", "advice": "" }}],
        "cronJobs": [{{ "id": "", "user": "root", "schedule": "", "command": ""}}]
    }}
    命令输出: {json.dumps(raw_data.get('forensics', []), indent=2)}
    你的任务：严格按模板生成包含所有键的JSON对象。如果某项没有发现，则返回空列表[]。
    """
    partial_report['modules']['forensics'] = call_llm_for_analysis(forensics_prompt)

    print("  [9/9] 正在分析: 文件完整性与内核...")
    integrity_kernel_prompt = f"""
    根据以下命令输出，生成一个JSON对象。
    - 对于 'integrity'，如果 'rpm -V' 无输出，status为'ok'，否则为'mismatched'，并提供details。
    - 对于 'kernel'，如果参数不合规，必须提供详细的 "details" (解释风险) 和 "advice" (提供修复命令)。
    JSON模板: {{
        "integrity": {{"files": [{{ "id": "", "file": "", "status": "ok|mismatched", "details": "" }}]}},
        "kernel": {{"params": [{{ "id": "", "param": "", "current": "", "recommended": "", "compliant": false, "details": "", "advice": "" }}]}}
    }}
    安全知识: ip_forward=0; accept_redirects=0; suid_dumpable=0。
    命令输出: {json.dumps(raw_data.get('integrity', []) + raw_data.get('kernel', []), indent=2)}
    你的任务：生成包含 "integrity" 和 "kernel" 两个顶级键的JSON对象。
    """
    result = call_llm_for_analysis(integrity_kernel_prompt)
    if result:
        partial_report['modules']['integrity'] = result.get('integrity')
        partial_report['modules']['kernel'] = result.get('kernel')

    print("✅ 所有模块分析完成！")
    return partial_report

# --- 5. 后处理与报告生成函数 ---
def deep_merge_dicts(dict1, dict2):
    result = dict1.copy()
    for key, value in dict2.items():
        if key in result and isinstance(result[key], dict) and isinstance(value, dict):
            result[key] = deep_merge_dicts(result[key], value)
        elif value is not None:
            result[key] = value
    return result

def post_process_and_calibrate(analyzed_data, template_data):
    print("🔍 正在对AI生成的数据进行后处理与校准 (精细化计分)...")
    final_data = deep_merge_dicts(template_data, analyzed_data)

    total_deduction = 0
    deduction_details = []
    
    scoring_rules = {
        "credentials": {"high": 12, "medium": 6, "low": 2},
        "integrity": {"high": 8, "medium": 4, "low": 2},
        "software_vuln": {"high": 8, "medium": 4, "low": 1},
        "config": {"high": 6, "medium": 3, "low": 1},
        "forensics": {"high": 5, "medium": 3, "low": 1},
        "network": {"high": 6, "medium": 3, "low": 1},
        "identity": {"high": 8, "medium": 4, "low": 1},
    }

    if 'credentials' in final_data['modules'] and final_data['modules']['credentials'].get('findings'):
        for item in final_data['modules']['credentials']['findings']:
            risk = item.get('risk', 'low').lower()
            points = scoring_rules['credentials'][risk]
            total_deduction += points
            deduction_details.append(f"- 凭证风险 '{item.get('file')}' ({risk}): -{points}分")

    if 'integrity' in final_data['modules'] and final_data['modules']['integrity'].get('files'):
        for item in final_data['modules']['integrity']['files']:
            if item.get('status') == 'mismatched':
                points = scoring_rules['integrity']['high']
                total_deduction += points
                deduction_details.append(f"- 文件完整性 '{item.get('file')}' (mismatched): -{points}分")

    if 'assets' in final_data['modules'] and final_data['modules']['assets'].get('software'):
        for item in final_data['modules']['assets']['software']:
            risk = item.get('risk', 'none').lower()
            if risk != 'none':
                points = scoring_rules['software_vuln'][risk]
                total_deduction += points
                deduction_details.append(f"- 软件漏洞 '{item.get('name')}' ({risk}): -{points}分")

    config_items = []
    if 'config' in final_data['modules'] and final_data['modules']['config'].get('policies'):
        config_items.extend(final_data['modules']['config']['policies'])
    if 'kernel' in final_data['modules'] and final_data['modules']['kernel'].get('params'):
        config_items.extend(final_data['modules']['kernel']['params'])
    if 'logging' in final_data['modules'] and final_data['modules']['logging'].get('auditStatus'):
        for audit in final_data['modules']['logging']['auditStatus']:
             config_items.append({'item': audit['item'], 'compliant': audit['status']})

    for item in config_items:
        if item.get('compliant') is False:
            points = scoring_rules['config']['medium']
            total_deduction += points
            deduction_details.append(f"- 不合规配置 '{item.get('item')}' (medium): -{points}分")

    if 'network' in final_data['modules']:
        if final_data['modules']['network'].get('openPorts'):
            for item in final_data['modules']['network']['openPorts']:
                risk = item.get('risk', 'none').lower()
                if risk != 'none':
                    points = scoring_rules['network'][risk]
                    total_deduction += points
                    deduction_details.append(f"- 开放端口 '{item.get('port')}' ({risk}): -{points}分")
        if final_data['modules']['network'].get('firewallRules'):
             for item in final_data['modules']['network']['firewallRules']:
                if item.get('compliant') is False:
                    points = scoring_rules['config']['medium']
                    total_deduction += points
                    deduction_details.append(f"- 防火墙配置 '{item.get('item')}' (medium): -{points}分")

    if 'identity' in final_data['modules'] and final_data['modules']['identity'].get('authorizedKeys'):
        for item in final_data['modules']['identity']['authorizedKeys']:
            risk = item.get('risk', 'none').lower()
            if risk != 'none':
                points = scoring_rules['identity'][risk]
                total_deduction += points
                deduction_details.append(f"- SSH免密登录 '{item.get('user')}' ({risk}): -{points}分")

    if 'forensics' in final_data['modules']:
        if final_data['modules']['forensics'].get('suspiciousCommands'):
            for item in final_data['modules']['forensics']['suspiciousCommands']:
                 risk = item.get('risk', 'none').lower()
                 if risk != 'none':
                    points = scoring_rules['forensics'][risk]
                    total_deduction += points
                    deduction_details.append(f"- 可疑命令 '{item.get('command')[:20]}...' ({risk}): -{points}分")
    
    score = max(0, 100 - total_deduction)
    final_data['score'] = score
    
    explanation_header = "安全总分基于100分基准，根据发现的风险项类型和严重性进行扣分：\n"
    final_data['scoreExplanation'] = explanation_header + "\n".join(deduction_details) + f"\n\n最终得分 = 100 - {total_deduction} = {score}"

    high_risks, medium_risks, low_risks = 0, 0, 0
    for detail in deduction_details:
        if '(high)' in detail: high_risks += 1
        elif '(medium)' in detail: medium_risks += 1
        elif '(low)' in detail: low_risks += 1
    final_data['risks'] = {'high': high_risks, 'medium': medium_risks, 'low': low_risks}

    summary_parts = []
    priority_actions = []
    if high_risks > 0:
        summary_parts.append(f"发现 {high_risks} 个高危风险项")
        priority_actions.append("立即处理所有高危风险项，特别是凭证泄露和关键服务配置。")
    if medium_risks > 0:
        summary_parts.append(f"发现 {medium_risks} 个中危风险项")
        priority_actions.append("审查并修复所有中危风险和不合规配置，加固系统。")

    if not summary_parts:
        final_data['executiveSummary']['overallStatus'] = "状态良好"
        final_data['executiveSummary']['summaryText'] = "本次扫描未发现严重安全风险，主机整体状态良好。请继续保持。"
    else:
        final_data['executiveSummary']['overallStatus'] = "存在风险"
        final_data['executiveSummary']['summaryText'] = "本次扫描发现多个安全问题，包括：" + "、".join(summary_parts) + "。请审查详情并根据优先处理事项进行修复。"
    
    final_data['executiveSummary']['priorityActions'] = priority_actions if priority_actions else ["保持当前良好的安全实践。"]

    tz = pytz.timezone('Asia/Shanghai')
    final_data['meta']['scanTime'] = datetime.now(tz).strftime("%Y-%m-%d %H:%M:%S %Z")
    # 关键修改：更新品牌名称和版本号
    final_data['meta']['scannerVersion'] = "主机御医 v1.0"
    final_data['meta']['modelUsed'] = "deepseek-ai/DeepSeek-V3"

    print(f"✅ 校准完成！最终得分: {score}")
    return final_data

def generate_html_report(report_data, template_path, output_path):
    with open('report_data.json', 'w', encoding='utf-8') as f:
        json.dump(report_data, f, ensure_ascii=False, indent=4)
    print("💾 最终的JSON数据已保存到 report_data.json 以供调试。")

    with open(template_path, 'r', encoding='utf-8') as f_template:
        template_content = f_template.read()

    start_str = "const reportData = "
    end_str = "};"
    start_index = template_content.find(start_str)
    end_index = template_content.find(end_str, start_index)

    if start_index != -1 and end_index != -1:
        report_data_json_str = json.dumps(report_data, indent=4, ensure_ascii=False)
        pre_script = template_content[:start_index + len(start_str)]
        post_script = template_content[end_index + len(end_str):]
        final_html = pre_script + report_data_json_str + ";" + post_script
    else:
        raise ValueError("无法在 report_template.html 中找到 'const reportData = ...' 占位符")

    with open(output_path, 'w', encoding='utf-8') as f:
        f.write(final_html)
    print(f"\n🎉 恭喜！最终报告已生成: {output_path}")

# --- 6. 主执行逻辑 ---
if __name__ == "__main__":
    try:
        import pytz
    except ImportError:
        print("正在安装 pytz 库...")
        subprocess.check_call([sys.executable, "-m", "pip", "install", "pytz"])
        import pytz

    with open('config.json', 'r') as f: config = json.load(f)
    server_config = config['server']

    raw_results = {}
    print("--- 开始执行远程命令 ---")
    for category, commands in COMMANDS_TO_RUN.items():
        raw_results[category] = []
        for cmd in commands:
            result = execute_ssh_command(server_config['hostname'], server_config['port'], server_config['username'], server_config['password'], cmd)
            raw_results[category].append(result)
    print("--- 所有命令执行完毕 ---")

    with open('templates/report_template.html', 'r', encoding='utf-8') as f:
        html_content = f.read()
    start_str = "const reportData = "
    end_str = "};"
    start_index = html_content.find(start_str)
    end_index = html_content.find(end_str, start_index)

    if start_index == -1 or end_index == -1:
        raise ValueError("模板文件 'report_template.html' 格式不正确，缺少 'const reportData' 变量定义。")

    json_template_str = html_content[start_index + len(start_str): end_index + 1]
    try:
        report_skeleton = json.loads(json_template_str)
    except json.JSONDecodeError as e:
        print(f"模板中的默认JSON数据解析失败: {e}")
        report_skeleton = {"meta": {}, "executiveSummary": {}, "modules": {}}

    analyzed_data = analyze_module_by_module(raw_results)

    if analyzed_data:
        final_data = post_process_and_calibrate(analyzed_data, report_skeleton)
        generate_html_report(final_data, 'templates/report_template.html', 'final_security_report.html')
    else:
        print("由于LLM分析失败，未能生成报告。")