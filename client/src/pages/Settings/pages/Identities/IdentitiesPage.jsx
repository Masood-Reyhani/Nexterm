import { useContext, useEffect, useState, useMemo } from "react";
import { useTranslation } from "react-i18next";
import { IdentityContext } from "@/common/contexts/IdentityContext.jsx";
import { UserContext } from "@/common/contexts/UserContext.jsx";
import { Permission } from "@/common/utils/permissions.js";
import { deleteRequest, getRequest, postRequest } from "@/common/utils/RequestUtil.js";
import { useToast } from "@/common/contexts/ToastContext.jsx";
import { mdiPlus, mdiTrashCan, mdiPencil, mdiKey, mdiAccount, mdiDomain, mdiLinkOff, mdiLink, mdiClose } from "@mdi/js";
import Icon from "@mdi/react";
import Button from "@/common/components/Button";
import SelectBox from "@/common/components/SelectBox";
import { ActionConfirmDialog } from "@/common/components/ActionConfirmDialog/ActionConfirmDialog.jsx";
import IdentityDialog from "./components/IdentityDialog";
import "./styles.sass";
import { SettingsHeading } from "@/common/components/SettingsDialog/SettingsHeading.jsx";
import EmptyState from "@/common/components/EmptyState";

export const IdentityCard = ({ identity, onEdit, onDelete, onAssign }) => {
    const { t } = useTranslation();
    
    const getIdentityTypeLabel = (type) => {
        if (type === "ssh") return t("settings.identities.dialog.authTypes.ssh");
        if (type === "both") return t("settings.identities.dialog.authTypes.both");
        if (type === "password-only") return t("settings.identities.dialog.authTypes.password-only");
        return t("settings.identities.dialog.authTypes.password");
    };
    
    return (
        <div className="identity-card">
            <div className="identity-info">
                <Icon path={mdiKey} className="identity-icon" />
                <div className="identity-details">
                    <h3>{identity.name}</h3>
                    <p className="identity-username">{identity.username || t("settings.identities.noUsername")}</p>
                    <div className="identity-tags">
                        <span className="identity-type">{getIdentityTypeLabel(identity.type)}</span>
                        {identity.inUse === false && (
                            <span className="identity-unused" title={t("settings.identities.notInUseHint")}>
                                <Icon path={mdiLinkOff} />
                                {t("settings.identities.notInUse")}
                            </span>
                        )}
                    </div>
                </div>
            </div>
            <div className="identity-actions">
                <Button icon={mdiLink} onClick={() => onAssign(identity)} title="Assign to servers" />
                <Button icon={mdiPencil} onClick={() => onEdit(identity)} title={t("settings.identities.editIdentity")} />
                <Button type="danger" icon={mdiTrashCan} onClick={() => onDelete(identity)} title={t("settings.identities.deleteIdentity")} />
            </div>
        </div>
    );
};

export const IdentitiesPage = () => {
    const { t } = useTranslation();
    const { identities, loadIdentities } = useContext(IdentityContext);
    const { hasPermission } = useContext(UserContext);
    const { sendToast } = useToast();

    const [dialogOpen, setDialogOpen] = useState(false);
    const [editingIdentity, setEditingIdentity] = useState(null);
    const [deleteConfirmDialog, setDeleteConfirmDialog] = useState({ open: false, identity: null });
    const [organizations, setOrganizations] = useState([]);
    const [selectedScope, setSelectedScope] = useState(null);
    const [assignmentIdentity, setAssignmentIdentity] = useState(null);
    const [availableServers, setAvailableServers] = useState([]);
    const [selectedServerIds, setSelectedServerIds] = useState([]);
    const [assignmentLoading, setAssignmentLoading] = useState(false);

    useEffect(() => {
        loadIdentities();
        const fetchOrganizations = async () => {
            try {
                const orgs = await getRequest("organizations");
                setOrganizations(orgs || []);
            } catch (error) {
                console.error("Failed to load organizations", error);
            }
        };
        fetchOrganizations();
    }, []);

    const flattenServers = (items, result = []) => {
        (items || []).forEach(item => {
            if (item.type === "folder" || item.type === "organization") flattenServers(item.entries, result);
            else if (item.type === "server") result.push(item);
        });
        return result;
    };

    const openAssignment = async (identity) => {
        setAssignmentIdentity(identity);
        setAssignmentLoading(true);
        try {
            const entries = await getRequest("entries/list");
            const servers = flattenServers(entries);
            const scoped = identity.organizationId ? servers.filter(server => server.organizationId === identity.organizationId) : servers;
            setAvailableServers(scoped);
            setSelectedServerIds(scoped.filter(server => (server.localIdentities || []).includes(identity.id)).map(server => server.id));
        } catch (error) {
            sendToast(t("common.error"), error.message || "Could not load servers");
            setAssignmentIdentity(null);
        } finally {
            setAssignmentLoading(false);
        }
    };

    const toggleServer = (serverId) => setSelectedServerIds(current =>
        current.includes(serverId) ? current.filter(id => id !== serverId) : [...current, serverId]
    );

    const saveAssignments = async () => {
        if (!assignmentIdentity) return;
        setAssignmentLoading(true);
        try {
            const removeEntryIds = availableServers
                .filter(server => (server.localIdentities || []).includes(assignmentIdentity.id) && !selectedServerIds.includes(server.id))
                .map(server => server.id);
            await postRequest("identities/" + assignmentIdentity.id + "/assign", { entryIds: selectedServerIds, removeEntryIds });
            sendToast(t("common.success"), "Identity assigned to selected servers");
            setAssignmentIdentity(null);
            loadIdentities();
        } catch (error) {
            sendToast(t("common.error"), error.message || "Could not assign identity");
        } finally {
            setAssignmentLoading(false);
        }
    };

    const scopeOptions = useMemo(() => {
        const options = [
            { value: null, label: t("settings.identities.personal"), icon: mdiAccount },
        ];
        organizations.forEach(org => {
            options.push({ value: org.id, label: org.name, icon: mdiDomain });
        });
        return options;
    }, [organizations, t]);

    const filteredIdentities = useMemo(() => {
        const globalIdentities = (identities || []).filter(i => !i.entryId);
        if (selectedScope === null) {
            return globalIdentities.filter(i => i.scope === 'personal');
        }
        return globalIdentities.filter(i => i.scope === 'organization' && i.organizationId === selectedScope);
    }, [identities, selectedScope]);

    const handleCreateNew = () => {
        setEditingIdentity(null);
        setDialogOpen(true);
    };

    const handleEdit = (identity) => {
        setEditingIdentity(identity);
        setDialogOpen(true);
    };

    const handleDialogClose = () => {
        setDialogOpen(false);
        setEditingIdentity(null);
        loadIdentities();
    };

    const handleDeleteRequest = (identity) => {
        setDeleteConfirmDialog({ open: true, identity });
    };

    const handleDeleteConfirm = async () => {
        const identity = deleteConfirmDialog.identity;

        try {
            await deleteRequest(`identities/${identity.id}`);
            sendToast(t("common.success"), t("settings.identities.deleteSuccess"));
            loadIdentities();
        } catch (error) {
            sendToast(t("common.error"), error.message || t("settings.identities.deleteError"));
        }

        setDeleteConfirmDialog({ open: false, identity: null });
    };

    return (
        <div className="identities-page">
            <div className="identities-section">
                <div className="section-header">
                    <div className="header-content">
                        <SettingsHeading>{t("settings.identities.title")}</SettingsHeading>
                        <p>{t("settings.identities.description")}</p>
                    </div>
                    <div className="header-actions">
                        {scopeOptions.length > 1 && (
                            <SelectBox
                                options={scopeOptions}
                                selected={selectedScope}
                                setSelected={setSelectedScope}
                            />
                        )}
                        {hasPermission(Permission.IDENTITIES_MANAGE) && (
                            <Button text={t("settings.identities.createIdentity")} icon={mdiPlus} onClick={handleCreateNew} />
                        )}
                    </div>
                </div>

                <div className="identities-grid">
                    {filteredIdentities.length > 0 ? (
                            filteredIdentities.map((identity) => <IdentityCard key={identity.id} identity={identity}
                                                                       onEdit={handleEdit}
                                                                       onDelete={handleDeleteRequest} onAssign={openAssignment} />)
                        ) :
                        <EmptyState icon={mdiKey} title={t("settings.identities.noIdentities")}
                                    description={t("settings.identities.noIdentitiesDescription")} />
                    }
                </div>
            </div>

            {assignmentIdentity && (
                <div className="identity-assignment-backdrop" role="presentation" onClick={() => !assignmentLoading && setAssignmentIdentity(null)}>
                    <div className="identity-assignment-dialog" role="dialog" aria-modal="true" onClick={event => event.stopPropagation()}>
                        <div className="identity-assignment-header">
                            <div><h3>Assign {assignmentIdentity.name} to servers</h3><p>Existing server identities will be kept.</p></div>
                            <Button icon={mdiClose} onClick={() => setAssignmentIdentity(null)} title="Close" />
                        </div>
                        {assignmentLoading && availableServers.length === 0 ? <p>Loading servers...</p> : availableServers.length ? (
                            <div className="identity-assignment-list">
                                {availableServers.map(server => (
                                    <label key={server.id} className="identity-assignment-server">
                                        <input type="checkbox" checked={selectedServerIds.includes(server.id) || ((server.identities || []).includes(assignmentIdentity.id) && !(server.localIdentities || []).includes(assignmentIdentity.id))} disabled={(server.identities || []).includes(assignmentIdentity.id) && !(server.localIdentities || []).includes(assignmentIdentity.id)} onChange={() => toggleServer(server.id)} />
                                        <span>{server.name}</span><small>{(server.identities || []).includes(assignmentIdentity.id) && !(server.localIdentities || []).includes(assignmentIdentity.id) ? "Inherited from folder" : (server.ip || server.protocol || "Server")}</small>
                                    </label>
                                ))}
                            </div>
                        ) : <p>No accessible servers are available in this scope.</p>}
                        <div className="identity-assignment-actions"><span>{selectedServerIds.length} selected</span>
                            <Button type="secondary" text="Cancel" onClick={() => setAssignmentIdentity(null)} />
                            <Button text={assignmentLoading ? "Saving..." : "Save assignments"} disabled={assignmentLoading} onClick={saveAssignments} />
                        </div>
                    </div>
                </div>
            )}
            <IdentityDialog 
                open={dialogOpen} 
                onClose={handleDialogClose} 
                identity={editingIdentity}
                organizationId={selectedScope}
            />

            <ActionConfirmDialog open={deleteConfirmDialog.open}
                                 setOpen={(open) => setDeleteConfirmDialog(prev => ({ ...prev, open }))}
                                 onConfirm={handleDeleteConfirm}
                                 text={t("settings.identities.deleteConfirm", { name: deleteConfirmDialog.identity?.name })}
            />
        </div>
    );
};
