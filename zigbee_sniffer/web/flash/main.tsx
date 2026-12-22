import {render} from "preact";
import {initTheme} from "../src/kit/theme";
import {FlashPage} from "./FlashPage";
import "../src/kit/tokens.css";
import "../src/kit/base.css";
import "../src/kit/zigbee.css";
import "../src/sniffer.css";
import "./flash.css";

initTheme("zbs.theme");
render(<FlashPage />, document.getElementById("app")!);
