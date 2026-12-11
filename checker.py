#coded by @dsncoder

import requests
import hashlib
import time
import json
import os
from datetime import datetime
from typing import List, Dict, Set, Tuple
from concurrent.futures import ThreadPoolExecutor, as_completed
from colorama import init, Fore, Style
import sys

# Инициализация colorama для цветного вывода
init(autoreset=True)

class EmailBreachChecker:
    def __init__(self):
        self.api_key = self.get_api_key()
        self.headers = {
            'hibp-api-key': self.api_key,
            'User-Agent': 'EmailBreachChecker/1.0'
        }
        self.base_url = 'https://haveibeenpwned.com/api/v3'
        self.rate_limit = 1.5  # Задержка между запросами (секунды)
        self.create_output_files()
        
    def get_api_key(self):
        """Получение API ключа от пользователя"""
        print(f"{Fore.CYAN}Для работы программы нужен API ключ Have I Been Pwned")
        print(f"{Fore.CYAN}Получить ключ можно на: https://haveibeenpwned.com/API/Key")
        api_key = input(f"{Fore.YELLOW}Введите ваш API ключ: ").strip()
        return api_key
    
    def create_output_files(self):
        """Создание необходимых файлов если их нет"""
        files = ['slitye_mails.txt', 'neslitye_mails.txt']
        for file in files:
            if not os.path.exists(file):
                with open(file, 'w', encoding='utf-8') as f:
                    f.write('')
                print(f"{Fore.GREEN}[+] Создан файл: {file}")
    
    def read_emails(self, filename: str) -> List[str]:
        """Чтение email адресов из файла"""
        try:
            with open(filename, 'r', encoding='utf-8') as f:
                emails = [line.strip() for line in f if line.strip()]
            return emails
        except FileNotFoundError:
            print(f"{Fore.RED}[!] Файл {filename} не найден")
            return []
    
    def save_result(self, email: str, status: str, breaches: List[str] = None):
        """Сохранение результата проверки"""
        filename = 'slitye_mails.txt' if status == 'breached' else 'neslitye_mails.txt'
        
        with open(filename, 'a', encoding='utf-8') as f:
            if status == 'breached' and breaches:
                f.write(f"{email} | Утечки: {', '.join(breaches)}\n")
            else:
                f.write(f"{email}\n")
    
    def check_single_email(self, email: str) -> Tuple[str, str, List[str]]:
        """Проверка одного email адреса"""
        try:
            # Проверка через Have I Been Pwned
            url = f"{self.base_url}/breachedaccount/{email}"
            params = {'truncateResponse': 'false'}
            
            response = requests.get(url, headers=self.headers, params=params)
            
            if response.status_code == 200:
                breaches = response.json()
                breach_names = [b['Name'] for b in breaches]
                return email, 'breached', breach_names
            elif response.status_code == 404:
                return email, 'clean', []
            else:
                return email, 'error', [f"HTTP {response.status_code}"]
                
        except Exception as e:
            return email, 'error', [str(e)]
    
    def check_emails_parallel(self, emails: List[str], max_workers: int = 3):
        """Параллельная проверка email адресов"""
        results = {'breached': [], 'clean': [], 'error': []}
        
        print(f"{Fore.CYAN}[*] Начинаю проверку {len(emails)} email адресов...")
        
        with ThreadPoolExecutor(max_workers=max_workers) as executor:
            future_to_email = {executor.submit(self.check_single_email, email): email for email in emails}
            
            for i, future in enumerate(as_completed(future_to_email), 1):
                email, status, data = future.result()
                
                if status == 'breached':
                    results['breached'].append((email, data))
                    print(f"{Fore.RED}[{i}/{len(emails)}] {email} - НАЙДЕНА УТЕЧКА! Сервисы: {', '.join(data[:3])}")
                    self.save_result(email, 'breached', data)
                elif status == 'clean':
                    results['clean'].append(email)
                    print(f"{Fore.GREEN}[{i}/{len(emails)}] {email} - Утечек не найдено")
                    self.save_result(email, 'clean')
                else:
                    results['error'].append((email, data))
                    print(f"{Fore.YELLOW}[{i}/{len(emails)}] {email} - Ошибка проверки: {data[0]}")
                
                # Соблюдение rate limit
                time.sleep(self.rate_limit)
        
        return results
    
    def load_local_breaches(self, filename: str = 'local_breaches.json') -> Dict:
        """Загрузка локальных баз утечек"""
        local_breaches = {}
        
        if os.path.exists(filename):
            try:
                with open(filename, 'r', encoding='utf-8') as f:
                    local_breaches = json.load(f)
                print(f"{Fore.GREEN}[+] Загружено {len(local_breaches)} локальных записей об утечках")
            except:
                print(f"{Fore.YELLOW}[!] Ошибка загрузки локальных баз")
        
        return local_breaches
    
    def check_local_breaches(self, email: str, local_breaches: Dict) -> List[str]:
        """Проверка по локальным базам утечек"""
        found_breaches = []
        
        # Хеширование email для поиска в локальных базах
        email_hash = hashlib.sha1(email.lower().encode()).hexdigest()
        email_hash_prefix = email_hash[:5]
        
        # Поиск в загруженных базах
        for breach_name, breach_data in local_breaches.items():
            if email_hash_prefix in breach_data.get('prefixes', []):
                # Дополнительная проверка в локальной базе
                if self.check_local_breach_file(email, breach_name):
                    found_breaches.append(breach_name)
        
        return found_breaches
    
    def check_local_breach_file(self, email: str, breach_name: str) -> bool:
        """Проверка в конкретном файле утечки"""
        breach_file = f"breaches/{breach_name}.txt"
        
        if os.path.exists(breach_file):
            try:
                with open(breach_file, 'r', encoding='utf-8', errors='ignore') as f:
                    # Чтение файла частями для экономии памяти
                    chunk_size = 8192
                    email_lower = email.lower()
                    
                    while True:
                        chunk = f.read(chunk_size)
                        if not chunk:
                            break
                        if email_lower in chunk.lower():
                            return True
            except:
                pass
        
        return False
    
    def print_statistics(self, results: Dict, total: int):
        """Вывод статистики проверки"""
        print(f"\n{Fore.CYAN}{'='*50}")
        print(f"{Fore.CYAN}СТАТИСТИКА ПРОВЕРКИ")
        print(f"{Fore.CYAN}{'='*50}")
        print(f"{Fore.WHITE}Всего проверено: {total}")
        print(f"{Fore.RED}Найдено утечек: {len(results['breached'])}")
        print(f"{Fore.GREEN}Безопасных: {len(results['clean'])}")
        print(f"{Fore.YELLOW}Ошибок: {len(results['error'])}")
        
        if results['breached']:
            print(f"\n{Fore.RED}ТОП-5 наиболее скомпрометированных сервисов:")
            all_breaches = []
            for _, breaches in results['breached']:
                all_breaches.extend(breaches)
            
            from collections import Counter
            top_breaches = Counter(all_breaches).most_common(5)
            for breach, count in top_breaches:
                print(f"{Fore.RED}  • {breach}: {count} раз")
        
        print(f"{Fore.CYAN}{'='*50}")
    
    def run(self):
        """Основной метод запуска программы"""
        print(f"{Fore.CYAN}{'='*60}")
        print(f"{Fore.CYAN}ПРОДВИНУТЫЙ ЧЕКЕР УТЕЧЕК ПОЧТ")
        print(f"{Fore.CYAN}{'='*60}")
        
        # Проверка наличия API ключа
        if not self.api_key:
            print(f"{Fore.RED}[!] API ключ не указан. Программа не может работать.")
            return
        
        # Проверка наличия файла с почтами
        if not os.path.exists('prov_mails.txt'):
            print(f"{Fore.RED}[!] Файл prov_mails.txt не найден!")
            print(f"{Fore.YELLOW}[*] Создайте файл prov_mails.txt и добавьте почты для проверки")
            return
        
        # Загрузка email адресов
        emails = self.read_emails('prov_mails.txt')
        if not emails:
            print(f"{Fore.RED}[!] Нет email адресов для проверки")
            return
        
        print(f"{Fore.GREEN}[+] Загружено {len(emails)} email адресов для проверки")
        
        # Загрузка локальных баз утечек
        local_breaches = self.load_local_breaches()
        
        # Выбор режима проверки
        print(f"\n{Fore.YELLOW}Выберите режим проверки:")
        print(f"{Fore.WHITE}1. Только Have I Been Pwned")
        print(f"{Fore.WHITE}2. Have I Been Pwned + локальные базы")
        
        choice = input(f"{Fore.CYAN}Ваш выбор (1/2): ").strip()
        
        # Проверка email адресов
        start_time = time.time()
        
        if choice == '2' and local_breaches:
            print(f"{Fore.CYAN}[*] Режим: онлайн + локальные базы")
            results = self.check_emails_parallel(emails)
            
            # Дополнительная проверка по локальным базам
            print(f"\n{Fore.CYAN}[*] Проверка по локальным базам...")
            for email in emails:
                local_results = self.check_local_breaches(email, local_breaches)
                if local_results:
                    print(f"{Fore.RED}[!] {email} найдена в локальных базах: {', '.join(local_results)}")
                    # Сохраняем результаты локальной проверки
                    self.save_result(email, 'breached', local_results)
        else:
            print(f"{Fore.CYAN}[*] Режим: только Have I Been Pwned")
            results = self.check_emails_parallel(emails)
        
        elapsed_time = time.time() - start_time
        
        # Вывод статистики
        self.print_statistics(results, len(emails))
        print(f"{Fore.WHITE}Время выполнения: {elapsed_time:.2f} секунд")
        
        print(f"\n{Fore.GREEN}[+] Результаты сохранены в:")
        print(f"{Fore.GREEN}    • slitye_mails.txt - скомпрометированные почты")
        print(f"{Fore.GREEN}    • neslitye_mails.txt - безопасные почты")

def main():
    """Точка входа"""
    try:
        checker = EmailBreachChecker()
        checker.run()
    except KeyboardInterrupt:
        print(f"\n{Fore.YELLOW}[!] Программа прервана пользователем")
    except Exception as e:
        print(f"{Fore.RED}[!] Критическая ошибка: {e}")
    
    input(f"\n{Fore.CYAN}Нажмите Enter для выхода...")
# coded by @dsncoder
if __name__ == "__main__":
    main()