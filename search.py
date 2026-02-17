import pandas as pd
import matplotlib.pyplot as plt
import json

print("\nЧтение данных...")

# Загрузка данных из файла
with open('botsv1.json', 'r', encoding='utf-8') as file:
    data = json.load(file)

# Извлечение результатов в DataFrame
results = [item['result'] for item in data]
df = pd.DataFrame(results)

print(f" Загружено записей: {len(df)}")
print(f" Найдено EventID: {sorted(df['EventCode'].unique())}")

# Понятные названия для событий из Windows Security Log
event_names = {
    '4624': 'Успешный вход',
    '4656': 'Запрос доступа к объекту',
    '4688': 'Создание процесса',
    '4689': 'Завершение процесса',
    '4703': 'Изменение прав пользователя'
}
df['event_name'] = df['EventCode'].astype(str).map(event_names)

# Добавляем временную метку
df['timestamp'] = pd.to_datetime(df['_time'].str.replace(' MDT', '').str.replace(' MST', ''))
df['hour'] = df['timestamp'].dt.hour


# Критерии подозрительности для разных EventID
suspicious_criteria = {
    '4624': 'Вход в нерабочее время',  # Логины ночью
    '4656': 'Доступ к системным файлам',        # Подозрительный доступ
    '4688': 'Создание подозрительного процесса', # Процессы из temp и т.д.
    '4703': 'Изменение привилегий'               # Эскалация прав
}

def is_suspicious(row):
    event = str(row['EventCode'])
    reasons = []

    # Event 4624 - проверка по времени
    if event == '4624':
        hour = row['hour']
        if hour < 6 or hour > 22:  # с 22:00 до 06:00
            reasons.append('Ночной вход')

    # Event 4656 - проверка доступа к системным папкам
    elif event == '4656':
        obj_name = str(row.get('Object_Name', '')).lower()
        if 'windows\\system32' in obj_name or 'program files' in obj_name:
            reasons.append('Доступ к системной папке')

    # Event 4688 - проверка подозрительных процессов
    elif event == '4688':
        proc_name = str(row.get('New_Process_Name', '')).lower()
        suspicious_procs = ['powershell', 'cmd', 'wscript', 'mshta']
        for proc in suspicious_procs:
            if proc in proc_name:
                reasons.append(f'Запуск {proc}')
                break

    # Event 4703 - изменение прав, поэтому подозрительно
    elif event == '4703':
        reasons.append('Изменение прав')

    return reasons

# Проверяем на подозрительность
df['suspicious_reasons'] = df.apply(is_suspicious, axis=1)
df['is_suspicious'] = df['suspicious_reasons'].apply(lambda x: len(x) > 0)

# Статистика
print(f" Всего подозрительных событий: {df['is_suspicious'].sum()}")
print(f" Процент подозрительных: {df['is_suspicious'].sum()/len(df)*100:.1f}%")

# Создаем фигуру с двумя графиками
fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(15, 6))

# ГРАФИК 1: Топ-10 подозрительных событий по EventID
suspicious_events = df[df['is_suspicious']]['EventCode'].value_counts()

if not suspicious_events.empty:
    colors = ['red', 'orange', 'gold', 'lightgreen', 'lightblue']
    bars1 = ax1.bar(range(len(suspicious_events)), suspicious_events.values,
                    color=colors[:len(suspicious_events)])

    # Подписи
    labels = [f"Event {code}\n{event_names.get(str(code), '')}"
              for code in suspicious_events.index]
    ax1.set_xticks(range(len(suspicious_events)))
    ax1.set_xticklabels(labels, rotation=0, ha='center')

    # Цифры над столбцами
    for bar in bars1:
        height = bar.get_height()
        ax1.text(bar.get_x() + bar.get_width()/2., height + 0.1,
                f'{int(height)}', ha='center', va='bottom', fontweight='bold')

    ax1.set_ylabel('Количество событий')
    ax1.set_title('Топ подозрительных событий по EventID', fontweight='bold')
    ax1.grid(axis='y', alpha=0.3)

# причина, по которой лог подозрительный
if df['is_suspicious'].any():
    all_reasons = []
    for reasons in df[df['is_suspicious']]['suspicious_reasons']:
        all_reasons.extend(reasons)

    from collections import Counter
    reason_counts = Counter(all_reasons).most_common(10)

    if reason_counts:
        reasons, counts = zip(*reason_counts)

        bars2 = ax2.barh(reasons, counts, color='coral')
        ax2.set_xlabel('Количество')
        ax2.set_title('Причина', fontweight='bold')

        # Цифры на графике
        for bar in bars2:
            width = bar.get_width()
            ax2.text(width + 0.1, bar.get_y() + bar.get_height()/2,
                    f'{int(width)}', ha='left', va='center', fontweight='bold')

        ax2.grid(axis='x', alpha=0.3)

plt.suptitle('Топ-10 подозрительных событий', fontsize=14, fontweight='bold')
plt.tight_layout()
plt.savefig('suspicious_events.png', dpi=150, bbox_inches='tight')
plt.show()

print(" Графики сохранены как 'suspicious_events.png'")

print("\n Статистика по EventID:")
event_stats = df['EventCode'].value_counts().sort_index()
for code, count in event_stats.items():
    name = event_names.get(str(code), 'Неизвестно')
    susp_count = len(df[(df['EventCode']==code) & (df['is_suspicious'])])
    print(f"  Event {code} - {name}:")
    print(f"    Всего: {count}, Подозрительных: {susp_count} ({susp_count/count*100:.0f}%)")

print("\n🔍 Топ-10 подозрительных событий:")

if df['is_suspicious'].any():
    # Группируем по EventID и причинам
    for i, (idx, row) in enumerate(df[df['is_suspicious']].head(10).iterrows(), 1):
        event = str(row['EventCode'])
        name = event_names.get(event, '')
        reasons = ', '.join(row['suspicious_reasons'])

        # Тип события
        details = ""
        if event == '4688' and 'New_Process_Name' in row:
            proc = str(row['New_Process_Name']).split('\\')[-1]
            details = f" - Процесс: {proc}"
        elif event == '4656' and 'Object_Name' in row:
            obj = str(row['Object_Name']).split('\\')[-1]
            details = f" - Объект: {obj}"
        elif event == '4703' and 'Process_Name' in row:
            proc = str(row['Process_Name']).split('\\')[-1]
            details = f" - Процесс: {proc}"

        print(f"  {i}. Event {event} ({name})")
        print(f"     Причина: {reasons}{details}")
        print(f"     Время: {row['timestamp']}")
        print()
else:
    print("  Подозрительных событий не найдено")
