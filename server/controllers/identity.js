const Identity = require("../models/Identity");
const Credential = require("../models/Credential");
const Entry = require("../models/Entry");
const EntryIdentity = require("../models/EntryIdentity");
const Folder = require("../models/Folder");
const FolderIdentityProfile = require("../models/FolderIdentityProfile");
const sequelize = require("../utils/database");
const { hasOrganizationAccess, hasOrganizationPermission, hasAccountPermission } = require("../utils/permission");
const { Permission } = require("../permissions/registry");
const OrganizationMember = require("../models/OrganizationMember");
const { Op } = require("sequelize");
const logger = require("../utils/logger");
const stateBroadcaster = require("../lib/StateBroadcaster");

const getAssignmentEntryScope = async (entry) => {
    if (entry.folderId) {
        const folder = await Folder.findByPk(entry.folderId);
        if (folder) return { organizationId: folder.organizationId || null, accountId: folder.accountId || null };
    }
    return { organizationId: entry.organizationId || null, accountId: entry.accountId || null };
};

const validateAccess = async (accountId, identity) => {
    if (!identity) return { valid: false, error: { code: 501, message: "Identity does not exist" } };
    if (identity.accountId && identity.accountId !== accountId) return { valid: false, error: { code: 403, message: "No permission to access this identity" } };
    if (identity.organizationId && !(await hasOrganizationAccess(accountId, identity.organizationId))) return { valid: false, error: { code: 403, message: "No access to this organization's identity" } };
    return { valid: true, identity };
};

const validateManageAccess = async (accountId, identity) => {
    if (!identity) return { valid: false, error: { code: 501, message: "Identity does not exist" } };
    if (identity.organizationId) {
        if (!(await hasOrganizationPermission(accountId, identity.organizationId, Permission.IDENTITIES_MANAGE)))
            return { valid: false, error: { code: 403, message: "You don't have permission to manage this organization's identities" } };
        return { valid: true, identity };
    }
    if (identity.accountId !== accountId) return { valid: false, error: { code: 403, message: "No permission to access this identity" } };
    if (!(await hasAccountPermission(accountId, Permission.IDENTITIES_MANAGE)))
        return { valid: false, error: { code: 403, message: "You don't have permission to manage identities" } };
    return { valid: true, identity };
};

const upsertCredential = async (identityId, type, secret, transaction = null) => {
    const existing = await Credential.findOne({ where: { identityId, type }, raw: false, transaction });
    if (existing) {
        existing.secret = secret;
        await existing.save({ transaction });
    } else {
        await Credential.create({ identityId, type, secret }, { transaction });
    }
};

const syncCredentials = async (identityId, type, password, sshKey, passphrase, transaction = null) => {
    if (type === "password" || type === "password-only") {
        if (password) await upsertCredential(identityId, "password", password, transaction);
        await Credential.destroy({ where: { identityId, type: { [Op.in]: ["ssh-key", "passphrase"] } }, transaction });
        return;
    }

    if (type === "both") {
        if (password) await upsertCredential(identityId, "password", password, transaction);
    } else if (type === "ssh") {
        await Credential.destroy({ where: { identityId, type: "password" }, transaction });
    }

    if (sshKey) await upsertCredential(identityId, "ssh-key", sshKey, transaction);
    // A replacement key without a passphrase must not keep the old key's passphrase
    if (passphrase !== undefined || sshKey) {
        if (passphrase) await upsertCredential(identityId, "passphrase", passphrase, transaction);
        else await Credential.destroy({ where: { identityId, type: "passphrase" }, transaction });
    }
};

module.exports.syncCredentials = syncCredentials;

module.exports.getIdentityCredentials = async (identityId) => {
    const creds = await Credential.findAll({ where: { identityId } });
    return creds.reduce((acc, c) => ({ ...acc, [c.type]: c.secret }), {});
};

module.exports.listIdentities = async (accountId, { transaction = null, withUsage = false } = {}) => {
    const personal = await Identity.findAll({ where: { accountId, organizationId: null }, transaction });
    const memberships = await OrganizationMember.findAll({ where: { accountId, status: "active" }, transaction });
    const orgIds = memberships.map(m => m.organizationId);
    const org = orgIds.length ? await Identity.findAll({ where: { organizationId: { [Op.in]: orgIds } }, transaction }) : [];
    
    const ids = [...personal, ...org].map(i => i.id);
    const usedIds = new Set();
    const entryIdsByIdentity = new Map();
    if (withUsage && ids.length) {
        const where = { identityId: { [Op.in]: ids } };
        const [entryLinks, folderLinks] = await Promise.all([
            EntryIdentity.findAll({ where, attributes: ["identityId", "entryId"], raw: true, transaction }),
            FolderIdentityProfile.findAll({ where, attributes: ["identityId"], group: ["identityId"], raw: true, transaction }),
        ]);
        entryLinks.forEach(row => {
            usedIds.add(row.identityId);
            entryIdsByIdentity.set(row.identityId, [...(entryIdsByIdentity.get(row.identityId) || []), row.entryId]);
        });
        folderLinks.forEach(row => usedIds.add(row.identityId));
    }

    const format = (i, scope) => ({ id: i.id, name: i.name, type: i.type, username: i.username, organizationId: i.organizationId, accountId: i.accountId, entryId: i.entryId || null, ...(withUsage ? { inUse: usedIds.has(i.id), entryIds: entryIdsByIdentity.get(i.id) || [] } : {}), scope });
    return [...personal.map(i => format(i, 'personal')), ...org.map(i => format(i, 'organization'))];
};

const createIdentityData = async (accountId, config, transaction = null, entryId = null) => {
    if (config.organizationId) {
        if (!(await hasOrganizationPermission(accountId, config.organizationId, Permission.IDENTITIES_MANAGE)))
            return { code: 403, message: "You don't have permission to manage this organization's identities" };
    } else if (!(await hasAccountPermission(accountId, Permission.IDENTITIES_MANAGE))) {
        return { code: 403, message: "You don't have permission to manage identities" };
    }
    const identity = await Identity.create({
        ...config, accountId: config.organizationId ? null : accountId, organizationId: config.organizationId || null,
        entryId,
        password: undefined, sshKey: undefined, passphrase: undefined,
    }, { transaction });
    await syncCredentials(identity.id, config.type, config.password, config.sshKey, config.passphrase, transaction);
    return identity;
};

module.exports.createIdentityInTransaction = createIdentityData;

module.exports.createIdentity = async (accountId, config) => {
    const identity = await createIdentityData(accountId, config);
    if (identity.code) return identity;

    logger.info("Identity created", { identityId: identity.id, name: identity.name, scope: config.organizationId ? 'organization' : 'personal' });
    stateBroadcaster.broadcast("IDENTITIES", { accountId, organizationId: config.organizationId });
    return identity;
};

module.exports.deleteIdentity = async (accountId, identityId) => {
    const identity = await Identity.findByPk(identityId);
    const check = await validateManageAccess(accountId, identity);
    if (!check.valid) return check.error;

    await Credential.destroy({ where: { identityId } });
    await EntryIdentity.destroy({ where: { identityId } });
    await Identity.destroy({ where: { id: identityId, ...(identity.organizationId ? { organizationId: identity.organizationId } : { accountId }) } });
    logger.info("Identity deleted", { identityId, name: identity.name });

    stateBroadcaster.broadcast("IDENTITIES", { accountId, organizationId: identity.organizationId });

    return { success: true, identity: { id: identity.id, name: identity.name, type: identity.type, organizationId: identity.organizationId, accountId: identity.accountId } };
};

const updateIdentityData = async (accountId, identityId, config, transaction = null) => {
    const identity = await Identity.findByPk(identityId, { transaction });
    const check = await validateManageAccess(accountId, identity);
    if (!check.valid) return check.error;

    const { password, sshKey, passphrase, accountId: _, organizationId: __, ...updateConfig } = config;
    await Identity.update(updateConfig, {
        where: { id: identityId, ...(identity.organizationId ? { organizationId: identity.organizationId } : { accountId }) },
        transaction,
    });

    const effectiveType = config.type || identity.type;
    await syncCredentials(identityId, effectiveType, password, sshKey, passphrase, transaction);
    return { success: true, identity };
};

module.exports.updateIdentityInTransaction = updateIdentityData;

module.exports.updateIdentity = async (accountId, identityId, config) => {
    const result = await updateIdentityData(accountId, identityId, config);
    if (result.code) return result;

    const identity = result.identity;
    logger.info("Identity updated", { identityId, name: config.name || identity.name });
    stateBroadcaster.broadcast("IDENTITIES", { accountId, organizationId: identity.organizationId });

    return { success: true, identity: {
        id: identity.id,
        name: config.name || identity.name,
        type: config.type || identity.type,
        organizationId: identity.organizationId,
        accountId: identity.accountId,
    } };
};

module.exports.moveIdentityToOrganization = async (accountId, identityId, organizationId) => {
    const identity = await Identity.findByPk(identityId);
    if (!identity) return { code: 501, message: "Identity does not exist" };
    if (identity.accountId !== accountId) return { code: 403, message: "Can only move your own personal identities" };
    if (!(await hasOrganizationPermission(accountId, organizationId, Permission.IDENTITIES_MANAGE))) return { code: 403, message: "You don't have permission to manage this organization's identities" };

    await sequelize.transaction(async (transaction) => {
        const profileRows = await FolderIdentityProfile.findAll({
            where: { identityId, accountId },
            transaction,
        });
        const folderIds = [...new Set(profileRows.map((row) => row.folderId))];
        const organizationFolders = folderIds.length ? await Folder.findAll({
            where: { id: { [Op.in]: folderIds }, organizationId },
            transaction,
        }) : [];

        const entryLinks = await EntryIdentity.findAll({ where: { identityId }, transaction });
        const entryIds = entryLinks.map((row) => row.entryId);
        const linkedEntries = entryIds.length ? await Entry.findAll({
            where: { id: { [Op.in]: entryIds } },
            transaction,
        }) : [];
        const linkedFolderIds = [...new Set(linkedEntries.map((entry) => entry.folderId).filter(Boolean))];
        const linkedFolders = linkedFolderIds.length ? await Folder.findAll({
            where: { id: { [Op.in]: linkedFolderIds } },
            transaction,
        }) : [];
        const foldersById = new Map(linkedFolders.map((folder) => [folder.id, folder]));
        const invalidEntryIds = linkedEntries.filter((entry) => {
            const entryOrganizationId = entry.folderId
                ? foldersById.get(entry.folderId)?.organizationId || null
                : entry.organizationId || null;
            return entryOrganizationId !== organizationId;
        }).map((entry) => entry.id);

        const keepsEntry = identity.entryId && !invalidEntryIds.includes(identity.entryId);
        await Identity.update({ accountId: null, organizationId, entryId: keepsEntry ? identity.entryId : null }, { where: { id: identityId }, transaction });
        const targetFolderIds = new Set(organizationFolders.map((folder) => folder.id));
        const invalidProfileRowIds = profileRows
            .filter((row) => !targetFolderIds.has(row.folderId))
            .map((row) => row.id);
        if (invalidProfileRowIds.length) {
            await FolderIdentityProfile.destroy({ where: { id: { [Op.in]: invalidProfileRowIds } }, transaction });
        }
        if (organizationFolders.length) {
            await FolderIdentityProfile.update({ accountId: null }, {
                where: { identityId, folderId: { [Op.in]: organizationFolders.map((folder) => folder.id) } },
                transaction,
            });
        }
        if (invalidEntryIds.length) {
            await EntryIdentity.destroy({ where: { identityId, entryId: { [Op.in]: invalidEntryIds } }, transaction });
        }
    });
    logger.info("Identity moved to organization", { identityId, name: identity.name, organizationId });

    stateBroadcaster.broadcast("IDENTITIES", { accountId, organizationId });

    return { success: true, identity: { id: identity.id, name: identity.name, type: identity.type, organizationId, accountId: null } };
};

module.exports.assignIdentityToEntries = async (accountId, identityId, entryIds, removeEntryIds = []) => {
    const identity = await Identity.findByPk(identityId);
    const check = await validateManageAccess(accountId, identity);
    if (!check.valid) return check.error;
    if (!Array.isArray(entryIds) || entryIds.some(id => !Number.isInteger(id) || id <= 0)
        || !Array.isArray(removeEntryIds) || removeEntryIds.some(id => !Number.isInteger(id) || id <= 0)) {
        return { code: 400, message: "Server selections must be lists of valid IDs" };
    }

    const accessible = new Map((await listIdentities(accountId)).map(item => [item.id, item]));
    const currentIdentity = accessible.get(identity.id);
    if (!currentIdentity) return { code: 403, message: "Identity is not available to this account" };

    const uniqueIds = [...new Set(entryIds)];
    const uniqueRemoveIds = [...new Set(removeEntryIds)].filter(id => !uniqueIds.includes(id));
    const allIds = [...new Set([...uniqueIds, ...uniqueRemoveIds])];
    const entries = allIds.length ? await Entry.findAll({ where: { id: { [Op.in]: allIds } } }) : [];
    if (entries.length !== allIds.length) return { code: 404, message: "One or more selected servers no longer exist" };

    const validated = [];
    for (const entry of entries) {
        if (entry.type !== "server") return { code: 400, message: "Identities can only be assigned to server entries" };
        const scope = await getAssignmentEntryScope(entry);
        if (scope.organizationId) {
            if (!(await hasOrganizationPermission(accountId, scope.organizationId, Permission.RESOURCES_MANAGE))) {
                return { code: 403, message: "You don't have permission to manage servers in this organization" };
            }
        } else if (scope.accountId && scope.accountId !== accountId) {
            return { code: 403, message: "You don't have permission to manage this server" };
        } else if (!(await hasAccountPermission(accountId, Permission.RESOURCES_MANAGE))) {
            return { code: 403, message: "You don't have permission to manage servers" };
        }

        if (currentIdentity.organizationId) {
            if (scope.organizationId !== currentIdentity.organizationId) {
                return { code: 403, message: "Organization identities can only be assigned to servers in the same organization" };
            }
        } else if (currentIdentity.accountId !== accountId) {
            return { code: 403, message: "You don't have permission to use this identity" };
        }
        if (currentIdentity.entryId && currentIdentity.entryId !== entry.id) {
            return { code: 400, message: "This identity is limited to another server. Make it global before assigning it in bulk." };
        }
        validated.push(entry);
    }

    await sequelize.transaction(async transaction => {
        for (const entry of validated) {
            if (uniqueRemoveIds.includes(entry.id)) {
                const linked = await EntryIdentity.findOne({ where: { entryId: entry.id, identityId }, transaction });
                await EntryIdentity.destroy({ where: { entryId: entry.id, identityId }, transaction });
                if (linked?.isDefault) {
                    const nextDefault = await EntryIdentity.findOne({
                        where: { entryId: entry.id },
                        order: [["createdAt", "ASC"]],
                        transaction,
                    });
                    if (nextDefault) await nextDefault.update({ isDefault: true }, { transaction });
                }
                continue;
            }
            const existing = await EntryIdentity.findOne({ where: { entryId: entry.id, identityId }, transaction });
            if (existing) continue;
            const hasDefault = await EntryIdentity.count({ where: { entryId: entry.id, isDefault: true }, transaction });
            await EntryIdentity.create({ entryId: entry.id, identityId, isDefault: hasDefault === 0 }, { transaction });
        }
    });

    const organizationIds = [...new Set(validated.map(entry => entry.organizationId).filter(Boolean))];
    for (const organizationId of organizationIds) stateBroadcaster.broadcast("ENTRIES", { accountId, organizationId });
    if (validated.some(entry => !entry.organizationId)) stateBroadcaster.broadcast("ENTRIES", { accountId });
    stateBroadcaster.broadcast("IDENTITIES", { accountId, organizationId: identity.organizationId });
    logger.info("Identity assigned to servers", { identityId, entryIds: uniqueIds, accountId });
    return { success: true, assigned: uniqueIds.length, unassigned: uniqueRemoveIds.length, organizationId: identity.organizationId || null };
};

module.exports.getIdentity = async (accountId, identityId) => {
    const identity = await Identity.findByPk(identityId);
    const check = await validateAccess(accountId, identity);
    return check.valid ? identity : check.error;
};
