'use strict';
'require form';
'require view';

return view.extend({

	render: function () {
		let m, s, o;

		m = new form.Map('mwan3', _('MultiWAN Manager - Globals'));

		s = m.section(form.NamedSection, 'globals', 'globals');

		o = s.option(form.Value, 'mmx_mask', _('Firewall mask'),
			_('Enter value in hex, starting with <code>0x</code>') + '<br />' +
			_('The mask selects the conntrack and packet mark bits used by mwan3. It must be a 32-bit value with at least 3 bits set; bits outside the mask are left untouched.'));
		o.default = '0x3F00';
		o.validate = function (section_id, value) {
			if (value == null || value == '')
				return _('Expecting a hexadecimal value like 0x3F00');

			if (!/^0x[0-9a-fA-F]{1,8}$/.test(value))
				return _('Expecting a hexadecimal value like 0x3F00');

			var mask = parseInt(value.substring(2), 16), bits = 0;

			for (var i = 0; i < 32; i++)
				if (mask & (1 << i))
					bits++;

			if (bits < 3)
				return _('The mask must have at least 3 bits set');

			return true;
		};

		o = s.option(form.Flag, 'logging', _('Logging'),
			_('Enables global firewall logging'));

		o = s.option(form.ListValue, 'loglevel', _('Loglevel'),
			_('Firewall loglevel'));
		o.default = 'notice';
		o.value('emerg', _('Emergency'));
		o.value('alert', _('Alert'));
		o.value('crit', _('Critical'));
		o.value('error', _('Error'));
		o.value('warning', _('Warning'));
		o.value('notice', _('Notice'));
		o.value('info', _('Info'));
		o.value('debug', _('Debug'));
		o.depends('logging', '1');

		o = s.option(form.DynamicList, 'rt_table_lookup',
			_('Routing table lookup'),
			_('Also scan this Routing table for connected networks'));
		o.datatype = 'uinteger';
		o.value('220', _('Routing table %d').format('220'));

		return m.render();
	}
})
