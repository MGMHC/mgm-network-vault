"""IPAM: VRFs, VLAN groups, VLANs, prefixes, IP addresses and FHRP groups (page and JSON API)."""
import netaddr
from flask import render_template, request, jsonify
from . import netutil
from .models import db, Device, Site, VRF, VLANGroup, VLAN, Prefix, IPAddress, FHRPGroup, FHRPGroupAssignment, MacSighting
from .web import bp, check_site, current_user, require_write, selected_site_id, site_filter, site_from, site_records



VLAN_STATUSES = {'active', 'reserved', 'deprecated'}
PREFIX_STATUSES = VLAN_STATUSES | {'container'}
IP_STATUSES = VLAN_STATUSES | {'dhcp', 'slaac'}


@bp.route('/ipam')
def ipam():
    """IPAM Management Dashboard: Subnets, Visual Utilization, VLANs, QinQ, VRFs, FHRP."""
    u = current_user()
    devs = site_filter(Device.query, Device).order_by(Device.name).all()
    user_sites_list = Site.query.order_by(Site.code).all() if (u and u.is_group_admin) else (u.assigned_sites if u else [])
    active_site_id = selected_site_id()
    return render_template('ipam.html', devices=devs, sites=user_sites_list, active_site_id=active_site_id)

@bp.route('/api/ipam/data')
def api_ipam_data():
    def filter_site(q, model):
        return site_records(q, model, request.args)

    vrfs = filter_site(VRF.query.order_by(VRF.name), VRF).all()
    vlan_groups = filter_site(VLANGroup.query.order_by(VLANGroup.name), VLANGroup).all()
    vlans = filter_site(VLAN.query.order_by(VLAN.vid), VLAN).all()
    prefixes = filter_site(Prefix.query.order_by(Prefix.prefix), Prefix).all()
    ips = filter_site(IPAddress.query.order_by(IPAddress.address), IPAddress).all()
    fhrps = filter_site(FHRPGroup.query.order_by(FHRPGroup.group_id), FHRPGroup).all()

    prefix_dicts = []
    for p in prefixes:
        p_dict = p.to_dict()
        p_dict['children'] = []
        prefix_dicts.append(p_dict)

    def safe_net(addr_str):
        if not addr_str:
            return None
        try:
            return netaddr.IPNetwork(addr_str)
        except Exception:
            return None

    nets = [safe_net(p['prefix']) for p in prefix_dicts]
    hierarchy = []
    for i, p1 in enumerate(prefix_dicts):
        net1 = nets[i]
        parent = None
        best_len = -1
        if net1:
            for j, p2 in enumerate(prefix_dicts):
                net2 = nets[j]
                # nest only inside the same VRF; most specific container wins
                if i != j and net2 and p2.get('vrf_id') == p1.get('vrf_id') and net1 in net2 and net1 != net2:
                    if net2.prefixlen > best_len:
                        best_len = net2.prefixlen
                        parent = p2
        if parent:
            parent['children'].append(p1)
        else:
            hierarchy.append(p1)

    total_prefixes = len(prefixes)
    total_ips = len(ips)
    total_vlans = len(vlans)
    total_vrfs = len(vrfs)
    total_fhrps = len(fhrps)

    # Enrich IPAM addresses with latest MAC/OUI endpoint fingerprint from MAC/IP History
    bare_ips = {ip.address.split('/')[0] for ip in ips if ip.address}
    sighting_by_ip = {}
    if bare_ips:
        sq = site_filter(MacSighting.query.join(Device, Device.id == MacSighting.device_id), Device)
        for s in sq.filter(MacSighting.ip.in_(bare_ips)).order_by(MacSighting.last_seen.desc(), MacSighting.id.desc()).all():
            if s.ip and s.ip not in sighting_by_ip:
                sighting_by_ip[s.ip] = s

    ip_dicts = []
    for ip in ips:
        d = ip.to_dict()
        bare = (ip.address or '').split('/')[0]
        s = sighting_by_ip.get(bare)
        if s:
            ep = netutil.classify_endpoint(s.mac)
            d['mac'] = netutil.format_mac(s.mac)
            d['vendor'] = ep['vendor']
            d['device_type'] = ep['category']
            d['device_type_label'] = ep['category_label']
        else:
            d['mac'] = ''
            d['vendor'] = ''
            d['device_type'] = ''
            d['device_type_label'] = ''
        ip_dicts.append(d)

    # Auto-populate discovered MacSighting and Device IPs inside configured prefixes
    prefix_net_pairs = [(p, n) for p, n in zip(prefixes, nets) if n is not None]
    if prefix_net_pairs:
        def _match_prefix(addr_str, dev_site_id=None):
            if not addr_str:
                return None, None
            ip_only = str(addr_str).split('/', 1)[0].strip()
            try:
                addr = netaddr.IPAddress(ip_only)
            except Exception:
                return None, None
            for p, n in prefix_net_pairs:
                if p.site_id is not None and dev_site_id is not None and p.site_id != dev_site_id:
                    continue
                if addr.version == n.version and addr in n:
                    return p, ip_only
            return None, None

        seen_discovered = set(bare_ips)

        # Discovered ARP/MAC sightings
        mac_q = site_filter(
            MacSighting.query.join(Device, Device.id == MacSighting.device_id),
            Device,
        ).filter(MacSighting.ip.isnot(None), MacSighting.ip != '').order_by(
            MacSighting.last_seen.desc(), MacSighting.id.desc()
        )
        for s in mac_q.all():
            p, ip_only = _match_prefix(s.ip, s.device.site_id if s.device else None)
            if not p or ip_only in seen_discovered:
                continue
            seen_discovered.add(ip_only)
            ep = netutil.classify_endpoint(s.mac)
            ip_dicts.append({
                'id': None,
                'address': ip_only,
                'dns_name': '',
                'status': 'active',
                'role': 'Discovered (ARP)',
                'description': f'VLAN {s.vlan}' if s.vlan else '',
                'site_id': p.site_id,
                'site_code': p.site.code if p.site else 'GLOBAL',
                'prefix_id': p.id,
                'prefix_cidr': p.prefix,
                'vrf_id': p.vrf_id,
                'vrf_name': p.vrf.name if p.vrf else 'Global',
                'device_name': s.device.name if s.device else '',
                'interface': s.port or '',
                'mac': netutil.format_mac(s.mac),
                'vendor': ep['vendor'],
                'device_type': ep['category'],
                'device_type_label': ep['category_label'],
                'discovered': True,
            })

        # Managed devices
        dev_q = site_filter(Device.query, Device).filter(Device.host.isnot(None), Device.host != '')
        for dev in dev_q.all():
            p, ip_only = _match_prefix(dev.host, dev.site_id)
            if not p or ip_only in seen_discovered:
                continue
            seen_discovered.add(ip_only)
            ip_dicts.append({
                'id': None,
                'address': ip_only,
                'dns_name': dev.hostname or dev.name or '',
                'status': 'active',
                'role': 'Network Device',
                'description': dev.model or dev.device_type or '',
                'site_id': dev.site_id,
                'site_code': dev.site.code if dev.site else 'GLOBAL',
                'prefix_id': p.id,
                'prefix_cidr': p.prefix,
                'vrf_id': p.vrf_id,
                'vrf_name': p.vrf.name if p.vrf else 'Global',
                'device_name': dev.name or '',
                'interface': 'Mgmt',
                'mac': '',
                'vendor': dev.model or dev.device_type or '',
                'device_type': 'switch',
                'device_type_label': 'Network Device',
                'discovered': True,
            })

    total_ips = len(ip_dicts)

    vlan_dicts = [v.to_dict() for v in vlans]
    existing_vids = {v.vid for v in vlans}
    disc_vlan_q = site_filter(
        MacSighting.query.join(Device, Device.id == MacSighting.device_id),
        Device,
    ).with_entities(MacSighting.vlan).filter(
        MacSighting.vlan.isnot(None), MacSighting.vlan != ''
    ).distinct()
    disc_vids = set()
    for (raw_v,) in disc_vlan_q.all():
        s = str(raw_v).strip()
        if s.isdigit():
            vid = int(s)
            if 1 <= vid <= 4094 and vid not in existing_vids:
                disc_vids.add(vid)
    for vid in sorted(disc_vids):
        vlan_dicts.append({
            'id': f'vid:{vid}',
            'vid': vid,
            'name': 'Discovered',
            'status': 'active',
        })
    vlan_dicts.sort(key=lambda x: x['vid'])

    return jsonify({
        'ok': True,
        'kpis': {
            'prefixes': total_prefixes,
            'ips': total_ips,
            'vlans': len(vlan_dicts),
            'vrfs': total_vrfs,
            'fhrp_groups': total_fhrps
        },
        'vrfs': [v.to_dict() for v in vrfs],
        'vlan_groups': [g.to_dict() for g in vlan_groups],
        'vlans': vlan_dicts,
        'prefixes': prefix_dicts,
        'hierarchy': hierarchy,
        'ip_addresses': ip_dicts,
        'fhrp_groups': [f.to_dict() for f in fhrps]
    })

@bp.route('/api/ipam/vrfs', methods=['POST'])
@require_write
def api_ipam_save_vrf():
    data = request.json or {}
    vrf_id = data.get('id')
    name = (data.get('name') or '').strip()
    if not name:
        return jsonify({'error': 'VRF name is required'}), 400

    rd = (data.get('rd') or '').strip()
    desc = (data.get('description') or '').strip()
    site_id = site_from(data)

    if vrf_id:
        v = db.session.get(VRF, vrf_id)
        if not v:
            return jsonify({'error': 'VRF not found'}), 404
        check_site(v.site_id)
    else:
        v = VRF()
        db.session.add(v)

    v.name = name
    v.rd = rd
    v.description = desc
    v.site_id = site_id
    db.session.commit()
    return jsonify({'ok': True, 'vrf': v.to_dict()})

@bp.route('/api/ipam/vrfs/<int:vid>/delete', methods=['POST'])
@require_write
def api_ipam_delete_vrf(vid):
    v = db.session.get(VRF, vid)
    if v:
        check_site(v.site_id)
        db.session.delete(v)
        db.session.commit()
    return jsonify({'ok': True})

@bp.route('/api/ipam/vlan-groups', methods=['POST'])
@require_write
def api_ipam_save_vlan_group():
    data = request.json or {}
    gid = data.get('id')
    name = (data.get('name') or '').strip()
    slug = (data.get('slug') or '').strip() or name.lower().replace(' ', '-')
    desc = (data.get('description') or '').strip()
    min_vid = int(data.get('min_vid') or 1)
    max_vid = int(data.get('max_vid') or 4094)
    site_id = site_from(data)

    if gid:
        g = db.session.get(VLANGroup, gid)
        if not g:
            return jsonify({'error': 'Group not found'}), 404
        check_site(g.site_id)
    else:
        g = VLANGroup()
        db.session.add(g)

    g.name = name
    g.slug = slug
    g.description = desc
    g.min_vid = min_vid
    g.max_vid = max_vid
    g.site_id = site_id
    db.session.commit()
    return jsonify({'ok': True, 'group': g.to_dict()})

@bp.route('/api/ipam/vlan-groups/<int:gid>/delete', methods=['POST'])
@require_write
def api_ipam_delete_vlan_group(gid):
    g = db.session.get(VLANGroup, gid)
    if g:
        check_site(g.site_id)
        db.session.delete(g)
        db.session.commit()
    return jsonify({'ok': True})

@bp.route('/api/ipam/vlans', methods=['POST'])
@require_write
def api_ipam_save_vlan():
    data = request.json or {}
    vlan_id = data.get('id')
    vid = int(data.get('vid') or 0)
    name = (data.get('name') or '').strip()
    if vid < 1 or vid > 4094 or not name:
        return jsonify({'error': 'Valid VLAN ID (1-4094) and Name are required'}), 400

    status = data.get('status') or 'active'
    if status not in VLAN_STATUSES:
        return jsonify({'error': 'Invalid status'}), 400
    role = (data.get('role') or '').strip()
    desc = (data.get('description') or '').strip()
    group_id = data.get('group_id')
    group_id = int(group_id) if group_id else None
    site_id = site_from(data)

    qinq_role = data.get('qinq_role') or None
    qinq_svlan_id = data.get('qinq_svlan_id')
    qinq_svlan_id = int(qinq_svlan_id) if qinq_svlan_id else None

    if vlan_id:
        v = db.session.get(VLAN, vlan_id)
        if not v:
            return jsonify({'error': 'VLAN not found'}), 404
        check_site(v.site_id)
    else:
        v = VLAN()
        db.session.add(v)

    v.vid = vid
    v.name = name
    v.status = status
    v.role = role
    v.description = desc
    v.group_id = group_id
    v.site_id = site_id
    v.qinq_role = qinq_role
    v.qinq_svlan_id = qinq_svlan_id
    db.session.commit()
    return jsonify({'ok': True, 'vlan': v.to_dict()})

@bp.route('/api/ipam/vlans/<int:vid>/delete', methods=['POST'])
@require_write
def api_ipam_delete_vlan(vid):
    v = db.session.get(VLAN, vid)
    if v:
        check_site(v.site_id)
        db.session.delete(v)
        db.session.commit()
    return jsonify({'ok': True})

@bp.route('/api/ipam/prefixes', methods=['POST'])
@require_write
def api_ipam_save_prefix():
    data = request.json or {}
    prefix_id = data.get('id')
    prefix_str = (data.get('prefix') or '').strip()
    if not prefix_str:
        return jsonify({'error': 'Subnet Prefix string is required (e.g. 10.10.0.0/24)'}), 400

    try:
        net = netaddr.IPNetwork(prefix_str)
        clean_prefix = str(net.cidr)
        family = net.version
    except Exception as e:
        return jsonify({'error': f'Invalid CIDR Prefix format: {e}'}), 400

    status = data.get('status') or 'active'
    if status not in PREFIX_STATUSES:
        return jsonify({'error': 'Invalid status'}), 400
    role = (data.get('role') or '').strip()
    is_pool = bool(data.get('is_pool'))
    desc = (data.get('description') or '').strip()
    
    site_id = site_from(data)
    
    vrf_id = data.get('vrf_id')
    vrf_id = int(vrf_id) if vrf_id else None

    vlan_id = data.get('vlan_id')
    if isinstance(vlan_id, str) and vlan_id.startswith('vid:'):
        try:
            vid = int(vlan_id.split(':', 1)[1])
            existing_vlan = VLAN.query.filter_by(vid=vid, site_id=site_id).first()
            if not existing_vlan:
                existing_vlan = VLAN(vid=vid, name=f'VLAN {vid}', status='active', site_id=site_id)
                db.session.add(existing_vlan)
                db.session.flush()
            vlan_id = existing_vlan.id
        except Exception:
            vlan_id = None
    else:
        vlan_id = int(vlan_id) if vlan_id else None

    if prefix_id:
        p = db.session.get(Prefix, prefix_id)
        if not p:
            return jsonify({'error': 'Prefix not found'}), 404
        check_site(p.site_id)
    else:
        p = Prefix()
        db.session.add(p)

    p.prefix = clean_prefix
    p.family = family
    p.status = status
    p.role = role
    p.is_pool = is_pool
    p.description = desc
    p.site_id = site_id
    p.vrf_id = vrf_id
    p.vlan_id = vlan_id
    db.session.commit()
    return jsonify({'ok': True, 'prefix': p.to_dict()})

@bp.route('/api/ipam/prefixes/<int:pid>/delete', methods=['POST'])
@require_write
def api_ipam_delete_prefix(pid):
    p = db.session.get(Prefix, pid)
    if p:
        check_site(p.site_id)
        db.session.delete(p)
        db.session.commit()
    return jsonify({'ok': True})

@bp.route('/api/ipam/ip-addresses', methods=['POST'])
@require_write
def api_ipam_save_ip():
    data = request.json or {}
    ip_id = data.get('id')
    addr_str = (data.get('address') or '').strip()
    if not addr_str:
        return jsonify({'error': 'IP Address is required'}), 400

    try:
        ip_obj = netaddr.IPNetwork(addr_str) if '/' in addr_str else netaddr.IPAddress(addr_str)
        family = ip_obj.version
        clean_addr = str(ip_obj)
    except Exception as e:
        return jsonify({'error': f'Invalid IP address format: {e}'}), 400

    status = data.get('status') or 'active'
    if status not in IP_STATUSES:
        return jsonify({'error': 'Invalid status'}), 400
    role = (data.get('role') or '').strip()
    dns_name = (data.get('dns_name') or '').strip()
    desc = (data.get('description') or '').strip()
    
    site_id = site_from(data)
    
    vrf_id = data.get('vrf_id')
    vrf_id = int(vrf_id) if vrf_id else None

    device_id = data.get('device_id')
    device_id = int(device_id) if device_id else None

    interface_name = (data.get('interface_name') or '').strip()

    fhrp_group_id = data.get('fhrp_group_id')
    fhrp_group_id = int(fhrp_group_id) if fhrp_group_id else None

    prefix_id = data.get('prefix_id')
    prefix_id = int(prefix_id) if prefix_id else None
    if not prefix_id:
        raw_ip = netaddr.IPAddress(clean_addr.split('/')[0])
        cand = Prefix.query.filter_by(site_id=site_id, vrf_id=vrf_id, family=family).all()
        best_len = -1
        for cp in cand:
            net = cp.network
            if net and raw_ip in net and net.prefixlen > best_len:  # most specific prefix wins
                best_len = net.prefixlen
                prefix_id = cp.id

    if ip_id:
        ip = db.session.get(IPAddress, ip_id)
        if not ip:
            return jsonify({'error': 'IP Address not found'}), 404
        check_site(ip.site_id)
    else:
        ip = IPAddress()
        db.session.add(ip)

    ip.address = clean_addr
    ip.family = family
    ip.status = status
    ip.role = role
    ip.dns_name = dns_name
    ip.description = desc
    ip.site_id = site_id
    ip.vrf_id = vrf_id
    ip.prefix_id = prefix_id
    ip.device_id = device_id
    ip.interface_name = interface_name
    ip.fhrp_group_id = fhrp_group_id
    db.session.commit()
    return jsonify({'ok': True, 'ip_address': ip.to_dict()})

@bp.route('/api/ipam/ip-addresses/<int:ipid>/delete', methods=['POST'])
@require_write
def api_ipam_delete_ip(ipid):
    ip = db.session.get(IPAddress, ipid)
    if ip:
        check_site(ip.site_id)
        db.session.delete(ip)
        db.session.commit()
    return jsonify({'ok': True})

@bp.route('/api/ipam/fhrp-groups', methods=['POST'])
@require_write
def api_ipam_save_fhrp():
    data = request.json or {}
    fid = data.get('id')
    protocol = (data.get('protocol') or 'vrrp').lower()
    group_id = int(data.get('group_id') or 1)
    auth_type = data.get('auth_type') or 'none'
    auth_key = data.get('auth_key') or ''
    virtual_ip = (data.get('virtual_ip') or '').strip()
    desc = (data.get('description') or '').strip()
    
    site_id = site_from(data)

    if fid:
        f = db.session.get(FHRPGroup, fid)
        if not f:
            return jsonify({'error': 'FHRP Group not found'}), 404
        check_site(f.site_id)
    else:
        f = FHRPGroup()
        db.session.add(f)

    f.protocol = protocol
    f.group_id = group_id
    f.auth_type = auth_type
    f.auth_key = auth_key
    f.virtual_ip = virtual_ip
    f.description = desc
    f.site_id = site_id
    db.session.commit()

    members = data.get('members')
    if isinstance(members, list):
        FHRPGroupAssignment.query.filter_by(group_id=f.id).delete()
        for m in members:
            dev_id = m.get('device_id')
            if dev_id:
                assign = FHRPGroupAssignment(
                    group_id=f.id,
                    device_id=int(dev_id),
                    interface_name=(m.get('interface_name') or '').strip(),
                    priority=int(m.get('priority') or 100)
                )
                db.session.add(assign)
        db.session.commit()

    return jsonify({'ok': True, 'fhrp_group': f.to_dict()})

@bp.route('/api/ipam/fhrp-groups/<int:fid>/delete', methods=['POST'])
@require_write
def api_ipam_delete_fhrp(fid):
    f = db.session.get(FHRPGroup, fid)
    if f:
        check_site(f.site_id)
        db.session.delete(f)
        db.session.commit()
    return jsonify({'ok': True})
