# 툴바 색에 맞춘 "갈라진 지구" 아이콘을 도형으로 그려 app.ico와 창 아이콘 PNG를 만드는 생성 스크립트
from pathlib import Path

from PIL import Image, ImageDraw

HERE = Path(__file__).resolve().parent
OUT_ICO = HERE / "app.ico"
OUT_PNG = HERE / "app_icon.png"  # 창 제목 표시줄·작업 표시줄 아이콘(main.rs가 include_bytes로 넣는다)
CANVAS = 1024  # 크게 그린 뒤 줄여서 가장자리를 부드럽게 만든다
SIZES = [(256, 256), (64, 64), (48, 48), (32, 32), (24, 24), (16, 16)]

# theme.rs 색 토큰과 같은 값이다
CHROME = (32, 37, 45, 255)  # #20252D
LINE = (54, 61, 72, 255)  # #363D48
TEXT = (220, 227, 234, 255)  # #DCE3EA
SIGNAL = (240, 178, 58, 255)  # #F0B23A


def px(v: float) -> int:
    """0~1 비율 좌표를 캔버스 픽셀로 바꾼다."""
    return round(v * CANVAS)


def box(x0: float, y0: float, x1: float, y1: float) -> list[int]:
    return [px(x0), px(y0), px(x1), px(y1)]


def draw_master() -> Image.Image:
    img = Image.new("RGBA", (CANVAS, CANVAS), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    # 배경: 툴바와 같은 어두운 둥근 사각형과 얇은 테두리
    d.rounded_rectangle(box(0, 0, 1, 1), radius=px(0.22), fill=LINE)
    d.rounded_rectangle(box(0.02, 0.02, 0.98, 0.98), radius=px(0.20), fill=CHROME)
    # 지구 고리(앰버)와 적도·경선(밝은 회색)
    d.ellipse(box(0.18, 0.18, 0.82, 0.82), outline=SIGNAL, width=px(0.085))
    d.line([(px(0.24), px(0.5)), (px(0.76), px(0.5))], fill=TEXT, width=px(0.06))
    d.ellipse(box(0.38, 0.22, 0.62, 0.78), outline=TEXT, width=px(0.055))
    # 갈라짐: 왼쪽 아래에서 오른쪽 위로 배경색 틈을 내 SNI 분할을 나타낸다
    d.line([(px(0.10), px(0.90)), (px(0.90), px(0.10))], fill=CHROME, width=px(0.10))
    return img


def main() -> None:
    master = draw_master()
    master.save(OUT_ICO, format="ICO", sizes=SIZES)
    master.resize((256, 256), Image.LANCZOS).save(OUT_PNG, format="PNG")
    print(f"생성 완료: {OUT_ICO}, {OUT_PNG}")


if __name__ == "__main__":
    main()
