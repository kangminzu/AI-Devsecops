# 바이너리 정적 분석 예제

세 C 파일로 만든 프로그램이 명령줄에서 정수 하나를 받아 제곱을 출력합니다. 0~9999의 정수는 성공하고, 인자 누락은 종료 코드 64, 형식 또는 범위 오류는 65를 반환합니다. [입출력 계약](contract.json)에서 입력, 표준 출력·오류와 종료 코드를 확인하거나 편집할 수 있습니다.

## Linux에서 실행하기

C17 컴파일러, make, GNU binutils의 strip·readelf, Python 3이 필요합니다. 이 디렉터리에서 실행하면 같은 원본의 심볼 보존 ELF와 제거 ELF를 만들고 각각 계약을 검사합니다.

```sh
make
readelf --file-header build/binary-demo build/binary-demo-stripped
readelf --symbols build/binary-demo | grep -E ' main$| parse_number$| format_square$'
readelf --symbols build/binary-demo-stripped
python3 verify.py --contract contract.json --output-dir build/receipts
```

보존본의 심볼 표에는 `main`, `parse_number`, `format_square`가 보이며 제거본에는 이 이름들이 없어야 합니다. `build/receipts`에는 두 원본의 관측 출력과 종료 코드가 저장됩니다.

## 앱에서 확인하는 범위

두 실행 파일을 앱의 **바이너리** 탭에서 개별 등록하면 파일 형식, 아키텍처, 해시와 정적 프로필을 받을 수 있습니다. 현재 제품은 정적 분석 보고서까지 제공합니다. 바이너리만으로 소스를 복원하거나 복원한 소스를 재빌드하는 기능은 제공하지 않습니다.
