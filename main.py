import subprocess
import os




def append_to_report(filename, section_title, content):
    base_name = os.path.basename(filename)
    file_name_only = os.path.splitext(base_name)[0]
    final_name = "results/" + file_name_only + "_analysis.txt"
    with open(final_name, "a", encoding="utf-8") as f:
        f.write(f"РАЗДЕЛ: {section_title}\n")
        f.write(content + "\n")



def file_ident(file_path):
    if not os.path.exists(file_path):
        print(f"\033[31mФайл {file_path} не найден\033[0m")
        return

    try:
        result = subprocess.run(['file', '-b', file_path], capture_output=True, text=True)
        output = result.stdout.lower()

        if "pcap" in output or "capture file" in output:
            msg = "Файл является дампом трафика \n"
            title  = "Тип файла"
            append_to_report(file_path, title, msg)
            traffic_analysis(file_path)

        elif "partition table" in output or "boot sector" in output or "expert witness" in output:
            msg = "Файл является образом диска \n"
            title = "Тип файла"
            append_to_report(file_path, title, msg)
            disk_analysis(file_path)

        elif "data" in output:
            check_for_ram = subprocess.run(['vol2', '-f', file_path, 'imageinfo'], capture_output=True, text=True)
            full_log = check_for_ram.stdout + check_for_ram.stderr
            if "No suggestion" not in full_log:
                msg = "Файл является дампом оперативной памяти \n"
                title = "Тип файла"
                append_to_report(file_path, title, msg)
                ram_analysis(file_path)
            else:
                print(f"\033[31mФайл {file_path} не является дампом трафика, диска или оперативной памяти\033[0m")

        else:
            print(f"\033[31mФайл {file_path} не является дампом трафика, диска или оперативной памяти\033[0m")

    except Exception as e:
        print(f"\033[31mОшибка при анализе: {e}\033[0m")


def ram_analysis(file_path):
    print(f"Файл {file_path} анализируется...")

    img_info = subprocess.run(['vol2', '-f', file_path, 'imageinfo'], capture_output=True, text=True)

    profile = ""
    for line in img_info.stdout.split('\n'):
        if "Suggested Profile(s)" in line:
            profile = line.split(':')[1].split(',')[0].strip()
            break
    append_to_report(file_path, "DUMP PROFILE", profile)
    vol_commands = {
        "PROCESS SCAN": "psscan",
        "COMMAND HISTORY": "consoles",
        "USER HASHES": "hashdump",
        "FILE SCAN": "filescan"
    }

    for title, cmd in vol_commands.items():
        res = subprocess.run(['vol2', '-f', file_path, f'--profile={profile}', cmd], capture_output=True, text=True)
        append_to_report(file_path, title, res.stdout)

    print(f"Анализ файла {file_path} завершен, отчет вы можете найти в папке results")


def disk_analysis(file_path):
    print(f"Файл {file_path} анализируется")

    mmls_res = subprocess.run(['mmls', file_path], capture_output=True, text=True)
    append_to_report(file_path, "PARTITION TABLE (MMLS)", mmls_res.stdout)

    offset = None
    lines = mmls_res.stdout.splitlines()

    for line in lines:
        if any(fs in line for fs in ["NTFS", "Linux", "Win95 FAT32", "Ext4"]):
            parts = line.split()
            for part in parts:
                if part.isdigit() and len(part) >= 4:
                    offset = part
                    break
            if offset:
                break

    if not offset:
        offset = "2048"

    fls_res = subprocess.run(['fls', '-r', '-o', offset, file_path], capture_output=True, text=True)
    append_to_report(file_path, "FILE SYSTEM LIST", fls_res.stdout)

    body_res = subprocess.run(['fls', '-m', 'C:', '-o', offset, file_path], capture_output=True, text=True)

    with open("temp.body", "w", encoding="utf-8") as b:
        b.write(body_res.stdout)

    mactime_res = subprocess.run(['mactime', '-b', 'temp.body'], capture_output=True, text=True)
    append_to_report(file_path, "TIMELINE ANALYSIS", mactime_res.stdout)

    if os.path.exists("temp.body"):
        os.system("rm temp.body")

    print(f"Анализ файла {file_path} завершен, отчет вы можете найти в папке results")


def traffic_analysis(file_path):
    print(f"Файл {file_path} анализируется...")

    tshark_commands = {
        "PROTOCOL HIERARCHY": ["-z", "io,phs", "-q"],
        "ENDPOINTS IP": ["-z", "endpoints,ip", "-q"],
        "TCP CONVERSATIONS": ["-z", "conv,tcp", "-q"],
        "HTTP OBJECTS EXPORT": ["--export-objects", "http,results/extracted_objects_from_traffic_dump", "-q"]
    }

    if not os.path.exists("results/extracted_objects_from_traffic_dump"):
        os.system("mkdir results/extracted_objects_from_traffic_dump")

    for title, args in tshark_commands.items():
        cmd = ['tshark', '-r', file_path] + args
        res = subprocess.run(cmd, capture_output=True, text=True)
        append_to_report(file_path, title, res.stdout)

    print(f"Анализ файла {file_path} завершен, отчет вы можете найти в папке results")



def main():
    check_for_dir = subprocess.run(['find', '.', '-type', 'd',  '-name', 'results'], capture_output=True, text=True)
    if check_for_dir.stdout == '':
        os.system("mkdir results")
    file_path = input("Введите путь до файлов через пробел: ")
    paths = file_path.split(" ")
    for path in paths:
        base_name = os.path.basename(path)
        file_name_only = os.path.splitext(base_name)[0]
        final_name = file_name_only + "_analysis.txt"
        check_for_file = subprocess.run(['find', './results', '-name', final_name], capture_output=True, text=True)
        if check_for_file.stdout == '':
            file_ident(path)
        else:
            print(f"Отчет о файле {path} уже существует в папке results")

if __name__ == "__main__":
    main()