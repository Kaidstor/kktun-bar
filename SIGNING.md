# Подпись сетевого фильтра

Для [обычной установки](README.md) достаточно локальной сборки. `./install.sh` использует подпись ad hoc и не устанавливает системное расширение. Наблюдение работает без учётной записи Apple Developer.

## Сборка с фильтром для разработки

Нужны macOS 15+, Xcode с macOS SDK 26+, XcodeGen, доступ к программе Apple Developer и собственные профили для приложения и системного расширения.

1. В отдельной копии проекта выберите свой базовый идентификатор приложения. Замените `ru.kaidstor.kktun-bar` на него во всех файлах из `git grep -l -F ru.kaidstor.kktun-bar`. Сохраните суффикс `.filter` у расширения. Согласуйте идентификаторы в спецификациях XcodeGen, скриптах, Info.plist, entitlements и `FilterID` в Swift. Имена служб моста `kktun-agy` к подписи отношения не имеют.
2. Зарегистрируйте оба идентификатора в своей команде. Сверьте права с `Packaging/Bar.entitlements` и `Packaging/Filter/Filter.entitlements`. Для обоих компонентов нужны Network Extensions с Content Filter и общая App Group, для приложения также System Extension. Убедитесь, что имя службы XPC начинается с идентификатора вашей группы.
3. Подготовьте сертификат Apple Development и профили для обоих компонентов с нужным тестовым Mac. Приватный ключ остаётся на машине сборки. Укажите идентификатор своей команды в переменной окружения `APPLE_TEAM_ID`, затем запустите `./build.sh --filter`. Скрипт не регистрирует устройства и не запрашивает новые профили.
4. Результат находится в `.build/Derived/Build/Products/Release/KKTun Bar.app`. После проверки подписи установите приложение в `/Applications`. Не запускайте две версии одновременно. При обновлении увеличьте номер сборки приложения и расширения вместе.
5. Если пользователь решил включить фильтр, потребуется разрешение macOS. До испытания блокировки проверьте доступ к настройкам сети и начните с отдельной тестовой группы. Снятие ограничений описано в [руководстве](GUIDE.md). Закрытие приложения само по себе не отключает правила.

## Распространение

Разработчик для своего форка подготавливает собственные идентификаторы, профили и сертификаты. Для распространения вне магазина нужны Developer ID, подходящие права для варианта System Extension и нотариальное заверение. Перенос пакета Apple Development в DMG не меняет тип подписи.

Отдельный проект для магазина описан в `store.yml`. Замените имена двух профилей `PROVISIONING_PROFILE_SPECIFIER` и данные издателя на свои. Задайте `APPLE_TEAM_ID` и `INSTALLER_IDENTITY` для Mac Installer Distribution. Команда `Store/build.sh` собирает архив и установочный пакет. Отправки в App Store Connect нет.

Документация Apple — [профили и устройства](https://developer.apple.com/documentation/technotes/tn3125-inside-code-signing-provisioning-profiles), [развёртывание Network Extension](https://developer.apple.com/documentation/technotes/tn3134-network-extension-provider-deployment) и [нотариальное заверение](https://developer.apple.com/documentation/security/notarizing-macos-software-before-distribution).
