import 'dart:async';
import 'dart:io';

import 'package:flutter/material.dart';
import 'package:flutter/services.dart';
import 'package:flutter_hbb/common.dart';
import 'package:flutter_hbb/models/platform_model.dart';
import 'package:flutter_hbb/models/server_model.dart';
import 'package:flutter_hbb/models/state_model.dart';
import 'package:provider/provider.dart';
import 'package:url_launcher/url_launcher.dart';
import 'package:window_manager/window_manager.dart';

const _red = Color(0xffe51f27);
const _anthracite = Color(0xff615d5e);

class Go2QuickSupportPage extends StatefulWidget {
  const Go2QuickSupportPage({super.key});

  @override
  State<Go2QuickSupportPage> createState() => _Go2QuickSupportPageState();
}
class _Go2QuickSupportPageState extends State<Go2QuickSupportPage>
    with WindowListener {
  Timer? _updateTimer;

  @override
  void initState() {
    super.initState();
    windowManager.addListener(this);
    _updateTimer = periodic_immediate(const Duration(seconds: 1), () async {
      await gFFI.serverModel.fetchID();
    });
  }

  @override
  void dispose() {
    _updateTimer?.cancel();
    windowManager.removeListener(this);
    super.dispose();
  }

  @override
  void onWindowClose() async {
    bind.mainOnMainWindowClose();
    await windowManager.setPreventClose(false);
    await windowManager.destroy();
    exit(0);
  }

  Future<void> _copy(BuildContext context, String value) async {
    await Clipboard.setData(ClipboardData(text: value));
    if (context.mounted) showToast('Copiato');
  }

  Widget _valueCard(BuildContext context, String label, String value) {
    return Container(
      padding: const EdgeInsets.symmetric(horizontal: 16, vertical: 10),
      decoration: BoxDecoration(
        color: Colors.white,
        border: Border.all(color: const Color(0xffdedcdc)),
        borderRadius: BorderRadius.circular(8),
      ),
      child: Row(children: [
        Expanded(
          child: Column(crossAxisAlignment: CrossAxisAlignment.start, children: [
            Text(label, style: const TextStyle(color: _anthracite, fontSize: 13)),
            const SizedBox(height: 3),
            SelectableText(value,
                style: const TextStyle(
                    color: _anthracite, fontSize: 21, letterSpacing: 1.2)),
          ]),
        ),
        IconButton(
          tooltip: 'Copia $label',
          onPressed: () => _copy(context, value),
          icon: const Icon(Icons.copy_outlined, color: _red),
        ),
      ]),
    );
  }

  Widget _connectionStatus(int status) {
    final (label, color) = switch (status) {
      1 => ('Pronto per la connessione', const Color(0xff32bea6)),
      0 => ('Connessione al server…', const Color(0xffffa000)),
      _ => ('Server non raggiungibile', _red),
    };
    return Row(mainAxisAlignment: MainAxisAlignment.center, children: [
      Container(
        width: 9,
        height: 9,
        decoration: BoxDecoration(color: color, shape: BoxShape.circle),
      ),
      const SizedBox(width: 8),
      Text(label, style: const TextStyle(fontSize: 13)),
    ]);
  }

  @override
  Widget build(BuildContext context) {
    return Theme(
      data: ThemeData(
        colorScheme: ColorScheme.fromSeed(seedColor: _red),
        scaffoldBackgroundColor: Colors.white,
        fontFamily: 'Open Sans',
        textTheme: Theme.of(context)
            .textTheme
            .apply(bodyColor: _anthracite, displayColor: _anthracite),
      ),
      child: Scaffold(
        body: ChangeNotifierProvider.value(
          value: gFFI.serverModel,
          child: Consumer<ServerModel>(builder: (context, model, _) {
            return Center(
              child: ConstrainedBox(
                constraints: const BoxConstraints(maxWidth: 430),
                child: Padding(
                  padding: const EdgeInsets.fromLTRB(26, 18, 26, 14),
                  child: DefaultTextStyle.merge(
                    style: const TextStyle(fontWeight: FontWeight.w300),
                    child: Column(mainAxisSize: MainAxisSize.min, children: [
                      Image.asset('assets/go2tec.png', height: 72),
                      const SizedBox(height: 18),
                      _valueCard(context, 'ID postazione', model.serverId.text),
                      const SizedBox(height: 10),
                      _valueCard(
                          context, 'Password temporanea', model.serverPasswd.text),
                      const SizedBox(height: 14),
                      _connectionStatus(model.connectStatus),
                      if (model.showElevation)
                        const Padding(
                          padding: EdgeInsets.only(top: 10),
                          child: Row(
                              mainAxisAlignment: MainAxisAlignment.center,
                              children: [
                                Icon(Icons.admin_panel_settings_outlined,
                                    color: _red),
                                SizedBox(width: 8),
                                Text('È richiesta l’elevazione amministrativa'),
                              ]),
                        ),
                      const SizedBox(height: 12),
                      FutureBuilder<String>(
                        future: bind.mainGetVersion(),
                        builder: (_, snapshot) => Text(
                            'Go2QuickSupport ${snapshot.data ?? ''}',
                            style: const TextStyle(fontSize: 11)),
                      ),
                      TextButton(
                        onPressed: () =>
                            launchUrl(Uri.parse('https://www.go2tec.it')),
                        child: const Text('www.go2tec.it',
                            style: TextStyle(color: _red)),
                      ),
                    ]),
                  ),
                ),
              ),
            );
          }),
        ),
      ),
    );
  }
}
