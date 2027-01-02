# Wi-Fi setup of a new device

The Pico opens a Wi-Fi network of its own. Its page lists the networks around and asks for the password. The Pico then tries to join, tells on the page how it went, and keeps name and password for the next start. Access point, DHCP, DNS, HTTP and TCP/IP run in the Wi-Fi chip, see [cyw_ap.h](../../addons/ap/cyw_ap.h) and [cyw_http.h](../../pico/http/cyw_http.h).

## Usage

1. Build the examples with `-DCYW_NET_HTTP=ON -DCYW_NET_AP=ON`. Change `SETUP_PASSWORD` in `main.c` first, best for each device: it protects the home password on the air. It is `pico-setup`.
2. Join the network `Pico setup ....` with a phone or a computer. If no page opens, enter `http://192.168.4.1/`.
3. Choose the network, enter its password and press Join.

One minute after the Pico has joined, its own network closes. At every later start it joins the home network, and opens its own again if that fails for 30 seconds.

Commands over USB: `i` shows the state, `f` forgets the home network. The password is never printed.

## Login page of phones

The DNS server in the chip answers every name with the address of the Pico, and the web server redirects every unknown page to its own. This is what phones and computers look for, as far as it is documented:

- Android asks for a known `http` page, and takes a redirect for a network with a login page. Android 11 and later can also learn the page from DHCP option 114 ([Android](https://developer.android.com/about/versions/11/features/captive-portal)).
- iOS 14 and later know option 114 too ([Apple](https://developer.apple.com/news/?id=q78sq5rv)). Developers report that it asks for `http://captive.apple.com/hotspot-detect.html` when it joins a network for the first time.

The Pico does not send option 114: its address has to be `https` with a certificate that the phone trusts. `https` pages do not open at all. No phone was tested. Some may leave the network again because it has no internet; then tell them to stay.

## Limitations

- **Name and password are in the flash of the Pico without encryption**, as a record of the [store](../../docs/api.md#what-stays-without-power). Who has the board can read them.
- The setup page is `http`. Everybody who knows the password of the setup network can listen.
- The radio has one channel. When the Pico joins the home network, its own network moves to that channel, and the phone has to join again. The page goes on asking until it gets an answer.
- If the home network also uses the addresses 192.168.4.x, the Pico cannot reach all of its devices until its own network has closed.
- One request at a time. While the Pico joins a network, the page gets no answers.
