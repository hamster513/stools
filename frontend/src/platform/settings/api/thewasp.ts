export const thewaspPath = '/api/settings/thewasp'

export const scopeLabels = {
  assets: ['Активы', 'Карточки хостов по имени, домену или IP-адресу.'],
  accounts: ['Учётные записи', 'Сведения о пользователях из Active Directory.'],
  av: ['Антивирус', 'Состояние защиты хоста по данным KSC.'],
  vm: ['Уязвимости хоста', 'Сводка риска и до 20 CVE для конкретного хоста.'],
  attack: ['MITRE ATT&CK', 'Связи CVE хоста с техниками ATT&CK.'],
  owners: ['Владельцы', 'Ответственные за серверы и их контакты.'],
  exposure: ['Публикации', 'Внешняя доступность хостов по данным Радара.'],
  software: ['Поиск ПО', 'Поиск серверов по продукту и версии.'],
  siem_coverage: ['Полнота сбора SIEM', 'Проверенные интервалы и число событий по IP. Тексты событий не передаются.'],
  network_path: ['Сетевой путь', 'Сохранённый результат NetTrace для направления, протокола и порта. Без сетевых проб.'],
  firewall_access: ['Решение firewall', 'Разрешение или запрет по снимку правил для внешней публикации. Доступность сервиса проверяется отдельно.'],
  vm_findings: ['Полная очередь уязвимостей', 'Выгрузка находок и их подробностей по всем хостам. Для сводки одного хоста достаточно права «Уязвимости хоста».'],
} as const
export type Scope = keyof typeof scopeLabels

export type AccessView = {
  source: 'environment' | 'database'
  revision: string
  has_token: boolean
  token_changed_at: string | null
  scopes: Scope[]
  available_scopes: Scope[]
}
