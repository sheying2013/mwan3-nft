'use strict';
'require poll';
'require view';
'require rpc';

const callMwan3Status = rpc.declare({
	object: 'mwan3',
	method: 'status',
	params: ['section'],
	expect: {  },
});

document.querySelector('head').appendChild(E('link', {
	'rel': 'stylesheet',
	'type': 'text/css',
	'href': L.resource('view/mwan3/mwan3.css')
}));

function renderMwan3Status(status) {
	if (!status.interfaces)
		return '<strong>%h</strong>'.format(_('No MWAN interfaces found'));

	var statusview = '';
	for ( var iface in status.interfaces) {
		var state = '';
		var css = '';
		var time = '';
		var tname = '';
		switch (status.interfaces[iface].status) {
			case 'online':
				state = _('Online');
				css = 'success';
				time = '%t'.format(status.interfaces[iface].online);
				tname = _('Uptime');
				break;
			case 'offline':
				state = _('Offline');
				css = 'danger';
				time = '%t'.format(status.interfaces[iface].offline);
				tname = _('Downtime');
				break;
			case 'notracking':
				state = _('No Tracking');
				if ((status.interfaces[iface].uptime) > 0) {
					css = 'success';
					time = '%t'.format(status.interfaces[iface].uptime);
					tname = _('Uptime');
				}
				else {
					css = 'warning';
					time = '';
					tname = '';
				}
				break;
			default:
				state = _('Disabled');
				css = 'warning';
				time = '';
				tname = '';
				break;
		}

		statusview += '<div class="alert-message %h">'.format(css);
		statusview += '<div><strong>%h:&#160;</strong>%h</div>'.format(_('Interface'), iface);
		statusview += '<div><strong>%h:&#160;</strong>%h</div>'.format(_('Status'), state);

		var route = routeStatusOf(status.interfaces[iface]);
		if (route == 'missing')
			statusview += '<div><strong>%h:&#160;</strong>%h</div>'.format(_('Policy route'), _('Missing from the kernel policy table'));
		else if (route == 'unknown')
			statusview += '<div><strong>%h:&#160;</strong>%h</div>'.format(_('Policy route'), _('Could not verify in the kernel policy table'));

		if (time)
			statusview += '<div><strong>%h:&#160;</strong>%h</div>'.format(tname, time);

		statusview += '</div>';
	}

	return statusview;
}

function routeStatusOf(iface) {
	var route = iface ? iface.route_status : null;

	return (route == 'missing') ? 'missing' : (route == 'unknown') ? 'unknown' : null;
}

function renderBackend(status) {
	var backend = status ? status.backend : null;
	var children = [ _('Backend: unknown') ];

	if (backend && backend.type == 'nftables') {
		children = [ _('Backend: native nftables') ];

		if (backend.version)
			children.push(' - ', _('Version: %h').format(backend.version));
	}
	else if (backend && backend.type) {
		children = [ _('Backend: %h').format(backend.type) ];
	}

	var route_state = backend ? backend.status : null;
	var route_abnormal = (route_state == 'route_missing' || route_state == 'route_error');

	if (route_abnormal && backend.route_ready === false) {
		if (route_state == 'route_missing')
			children.push(E('br'), E('em', [ _('An online interface is missing its default policy route.') ]));
		else
			children.push(E('br'), E('em', [ _('The default policy route of an online interface could not be verified.') ]));
	}
	else if (backend && backend.ready === false) {
		children.push(E('br'), E('em', [ _('The nftables ruleset is not loaded, no interface is tracked by the firewall backend.') ]));
	}

	return E('div', { 'id': 'mwan3-backend', 'class': 'cbi-section-descr' }, children);
}

return view.extend({
	load: function() {
		return callMwan3Status("interfaces");
	},

	render: function (data) {
		poll.add(function() {
			return callMwan3Status("interfaces").then(function(result) {
				var view = document.getElementById('mwan3-service-status');
				view.innerHTML = renderMwan3Status(result);

				var backend = document.getElementById('mwan3-backend');
				if (backend)
					backend.parentNode.replaceChild(renderBackend(result), backend);
			});
		});

		return E('div', { class: 'cbi-map' }, [
			E('h2', [ _('MultiWAN Manager - Overview') ]),
			renderBackend(data),
			E('div', { class: 'cbi-section' }, [
				E('div', { 'id': 'mwan3-service-status' }, [
					E('em', { 'class': 'spinning' }, [ _('Collecting data ...') ])
				])
			])
		]);
	},

	handleSaveApply: null,
	handleSave: null,
	handleReset: null
})
