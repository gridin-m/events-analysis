"""
Seaborn — это библиотека для создания статистических графиков на Python.
Она построена на основе библиотеки Matplotlib и тесно интегрирована со структурами данных из Pandas.

Pandas — программная библиотека для языка программирования Python для обработки и анализа данных.
Предназначена для работы с данными в табличном виде, например, в виде таблиц Excel, CSV-файлов или баз данных.

Matplotlib — библиотека на языке программирования Python
для визуализации данных двумерной и трёхмерной графикой.
"""

import json

import matplotlib.pyplot as plt
import pandas as pd
import seaborn as sns

sns.set_style("whitegrid")

def load_json_data(file_path):
    with open(file_path, 'r') as file:
        data = json.load(file)

    # преобразуем в датафрейм
    dataf = pd.DataFrame(data['events'])

    # преобразуем в datetime
    dataf['timestamp'] = pd.to_datetime(dataf['timestamp'])

    # определяем тип события
    dataf['event_type'] = dataf['signature'].apply(lambda x: x.split(' ')[0])

    return dataf


def analyze(df):

    # анализ информации
    print(f"\nОбщая информация о данных:")
    print(f"Всего событий: {len(df)}")

    event_counts = df['event_type'].value_counts()

    print(f"\nРаспределение событий по типам:")
    for event_type, count in event_counts.items():
        percentage = (count / len(df)) * 100
        print(f"    {event_type}: {count} событий ({percentage:.1f}%)")

    return event_counts


def visualize(event_counts):

    # для визуализации создаём столбчатую диаграмму
    plt.figure(figsize=(12, 8))
    ax = sns.barplot(x=event_counts.index, y=event_counts.values, palette="viridis")

    plt.title('Распределение типов событий',
              fontsize=16, fontweight='bold')
    plt.xlabel('Тип события', fontsize=12)
    plt.ylabel('Количество событий', fontsize=12)

    # добавляем значения на столбцы
    for i, v in enumerate(event_counts.values):
        ax.text(i, v + 0.5, str(v), ha='center', fontsize=10, fontweight='bold')

    plt.xticks(rotation=45, ha='right')
    plt.tight_layout()
    plt.savefig('distribution.png', dpi=300, bbox_inches='tight')
    plt.show()

def main():
    # загружаем данные из events.json
    data = load_json_data('events.json')

    print(f"\nПервые 5 строк датафрейма:")
    print(data.head())

    print(f"\nИнформация о датафрейме:")
    print(data.info())

    # анализируем данные
    event_counts = analyze(data)

    # визуализация
    visualize(event_counts)

    # сохранение результатов в файлы
    print("distribution.png")

    return data

if __name__ == "__main__":
    dataframe = main()